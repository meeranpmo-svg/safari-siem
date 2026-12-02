// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
/* Single sign-on status, shared by Operations Command and Network Estate - READ ONLY.
 *   zybSso.load()        → Promise<{ cfg, cfgErr, groups, groupsErr }>  (never rejects)
 *                          cfg    = GET /auth/admin/config .sso   (the sign-in service; administrators)
 *                          groups = GET /api/itam/sso-groups       (the AD group → role mapping and its approval; operators)
 *   zybSso.summary(d)    → { show, setUp, enabled, provider, mfa, mapped, byRole{admin,operator,viewer}, open, tile{v,sub,tone},
 *                            foot, findings[{sev,t,fix,page}], note }
 * Nothing about sign-in, accounts, passwords or 2FA is changed from here: local accounts with 2FA stay the way in. */
(function () {
  'use strict';
  function get(u) { return new Promise(function (ok, bad) { var x = new XMLHttpRequest(); x.open('GET', u); x.withCredentials = true; x.timeout = 30000; x.zybQuiet = true;
    x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* the status says what happened */ } if (x.status >= 200 && x.status < 300 && j) ok(j); else bad(Object.assign(new Error((j && j.error) || 'HTTP ' + x.status), { status: x.status })); };
    x.onerror = x.ontimeout = function () { bad(Object.assign(new Error('not reachable'), { status: 0 })); }; x.send(); }); }
  // shared: callers at the same moment get one request, and a result is kept 90 s in this page (memory only - nothing is written
  // to the browser's storage); a failed read (null) is not kept, so the next caller asks again. load({ fresh: true }) skips the cache.
  var MEMO = null;
  function load(o) {
    if (MEMO && !(o && o.fresh) && (MEMO.p || Date.now() - MEMO.at < 90000)) return MEMO.p || Promise.resolve(MEMO.v);
    var m = { at: Date.now() };
    m.p = loadRaw().then(function (v) { m.v = v; m.at = Date.now(); m.p = null; if (v == null && MEMO === m) MEMO = null; return v; });
    MEMO = m; return m.p;
  }
  function loadRaw() {
    var d = { cfg: null, cfgErr: null, groups: null, groupsErr: null };
    return Promise.all([get('/auth/admin/config').then(function (c) { d.cfg = (c && c.sso) || {}; }, function (e) { d.cfgErr = e; }),
      get('/api/itam/sso-groups').then(function (g) { d.groups = g; }, function (e) { d.groupsErr = e; })]).then(function () { return d; });
  }
  function summary(d) {
    var SS = d.cfg, SG = d.groups, out = { show: false, setUp: false, enabled: null, provider: '', mfa: null, mapped: 0, byRole: { admin: 0, operator: 0, viewer: 0 }, open: null, tile: null, foot: '', findings: [], note: '' };
    if (!SS && !SG) { if (d.cfgErr && d.cfgErr.status !== 403) { out.show = true; out.note = d.cfgErr.status === 404 ? 'not installed on this server yet - run the update' : d.cfgErr.status === 0 ? 'the sign-in service did not answer' : d.cfgErr.message; } return out; }
    out.show = true;
    if (SS && !SS.issuer && !SS.clientId) { out.tile = { v: 'not set up', sub: 'local accounts with 2FA', tone: '' };
      out.note = 'Not set up: people sign in with platform accounts and 2FA. To sign in with AD accounts: Integration Hub → Single sign-on (AD FS on premises, or Microsoft Entra ID).'; return out; }
    out.setUp = true;
    var RM = SS ? SS.roleMap || {} : (SG && SG.applied ? (SG.applied.mappings || []).reduce(function (o, m) { o[m.group] = m.role; return o; }, {}) : {});
    Object.keys(RM).forEach(function (x) { var r = String(RM[x]).toLowerCase(); if (out.byRole[r] != null) out.byRole[r]++; });
    out.mapped = Object.keys(RM).length; out.open = SG ? SG.open || null : null;
    if (SS) { out.enabled = !!SS.enabled; out.provider = String(SS.provider || 'OpenID Connect'); out.mfa = SS.requireMfa !== false; }
    var en = out.enabled, risky = en && (!out.mapped || out.mfa === false || (SS.defaultRole && SS.defaultRole !== 'none'));
    out.tile = { v: en == null ? out.mapped + ' group(s)' : en ? 'on' : 'off', sub: SS ? out.provider + (out.mfa ? ' · MFA required' : ' · MFA not required') : 'AD groups mapped', tone: en === false ? 'warn' : risky ? 'bad' : en ? 'ok' : '' };
    out.foot = (SS ? (en ? 'On' : 'Not switched on') + ' · ' + out.provider + ' · ' : '') + out.mapped + ' AD group(s) mapped' + (out.open ? ' · ' + out.open.id + ' ' + out.open.status : '');
    var F = out.findings;
    if (SS && en && !out.mapped) F.push({ sev: 'high', t: 'Single sign-on is on but no AD group is mapped to a role - nobody can sign in with it', fix: 'Map AD groups to roles (SSO Access from AD); a second administrator approves', page: 'sso-access.html' });
    if (SS && en && out.mfa === false) F.push({ sev: 'high', t: 'Single sign-on does not require MFA', fix: 'Require MFA in Identity & Sign-in, and an MFA access control policy on AD FS (or Conditional Access on Entra ID)', page: 'connections.html' });
    if (SS && en && SS.defaultRole && SS.defaultRole !== 'none') F.push({ sev: 'high', t: 'Anyone who signs in with single sign-on and is in no mapped group gets the ' + SS.defaultRole + ' role', fix: 'Set the default role to none: only mapped AD groups get access', page: 'connections.html' });
    if (SS && !en) F.push({ sev: 'low', t: 'Single sign-on is set up (' + out.provider + ') but not switched on', fix: 'Test it, map the AD groups, then switch it on in the single sign-on set-up', page: 'connections.html' });
    if (SS && SS.issuer && SS.hasSecret === false) F.push({ sev: 'medium', t: 'Single sign-on has no client secret stored', fix: 'Paste the AD FS shared secret / Entra client secret in the single sign-on set-up', page: 'connections.html' });
    if (out.open) F.push({ sev: 'low', t: 'AD group mapping ' + out.open.id + ' ' + (out.open.status === 'approved' ? 'approved - waiting to be applied' : 'waiting for a second administrator'), fix: 'Proposed by ' + (out.open.by || '?') + '; a different administrator ' + (out.open.status === 'approved' ? 'applies it' : 'approves it'), page: 'sso-access.html' });
    return out;
  }
  window.zybSso = { load: load, summary: summary };
})();
