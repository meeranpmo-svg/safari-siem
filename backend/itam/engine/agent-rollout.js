// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Agent rollout for Windows administrators (ui/agents.html "Install on many Windows computers"): which Windows servers, VMs and PCs
 * in IT Asset Management have no asset agent yet (or a silent one), and a DEPLOYMENT key for the computers an administrator picks:
 * one key that enrols only those computer names, each once, and expires within a week (engine/agentgw.js issueToken with hosts).
 * The page turns it into the install command (one computer), a push script the administrator runs from their own admin PC with
 * their own Windows rights (Invoke-Command over WinRM - no Windows password ever reaches this platform), or a Group Policy startup
 * script; every route downloads the agent from this portal and checks its SHA-256 before running it.
 *   GET  /agents/rollout        operator  Windows computers with their agent state, the deployment keys and how far each got
 *   POST /agents/rollout/key    admin     {hosts[], hours?, site?, note?} → the key, shown once                    audited
 */
const { body } = require('./check');

const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const s = (v, m = 200) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, m);
const short = (h) => String(h || '').trim().split('.')[0].toUpperCase();
const isHuman = (u) => { const x = String(u || '').trim(); return !!x && !/^(?:(?:system|duty|core|ai|svc|service|agent|bot|zyb)(?:[:._@-]|$)|sentra-(?:siem|itam)(?:[:._@-]|$))/i.test(x); };
const TYPES = ['server', 'vm', 'workstation', 'laptop'];
const CLOSED = /retired|disposed|lost|stolen|in_stock|in-stock/i;

function createAgentRollout(app, opts = {}) {
  const store = app.store, gw = opts.agentgw || app.agentgw, now = opts.now || Date.now;
  function view() {
    const agents = gw.listAgents().filter((a) => a.status !== 'revoked'), byAsset = new Map(), byName = new Map();
    for (const a of agents) { if (a.asset_id) byAsset.set(a.asset_id, a); byName.set(short(a.name), a); }
    const rows = store.collection('assets').all((a) => TYPES.includes(a.type) && !CLOSED.test(a.status || '') && (!a.os || /windows/i.test(a.os))).slice(0, 20000).map((a) => {
      const host = short(a.hostname || a.name), ag = byAsset.get(a.id) || byName.get(host) || null;
      return { id: s(a.id, 80), name: s(a.name, 120), host, type: a.type, os: s(a.os, 80), site: s(a.site || a.location, 80), ip: s(a.mgmt_ip || a.ip, 45),
        state: !ag ? 'none' : ag.stale ? 'silent' : 'connected', agent_last_seen: ag ? ag.last_seen : null, os_unknown: !a.os };
    }).filter((r) => /^[A-Z0-9][A-Z0-9-]{0,62}$/.test(r.host))
      .sort((x, y) => ({ none: 0, silent: 1, connected: 2 }[x.state] - { none: 0, silent: 1, connected: 2 }[y.state]) || x.name.localeCompare(y.name));
    const t = now(), keys = gw.listTokens().filter((k) => k.kind === 'deployment').sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 30)
      .map((k) => Object.assign({}, k, { expired: Date.parse(k.expires_at) < t }));
    const c = (st) => rows.filter((r) => r.state === st).length;
    return { kpis: { windows: rows.length, connected: c('connected'), silent: c('silent'), none: c('none'), servers: rows.filter((r) => r.type === 'server' || r.type === 'vm').length },
      computers: rows, deployments: keys, sites: [...new Set(rows.map((r) => r.site).filter(Boolean))].sort(),
      note: 'Windows computers from IT Asset Management (servers, VMs, PCs; operating system Windows or not known yet). A computer counts as connected when its asset agent reported within ' + gw.staleH + ' hours.' };
  }
  function createKey(b0, who) {
    if (!isHuman(who.user)) throw httpErr(403, 'a person creates a deployment key');
    const b = body(b0).list('hosts', { required: true, max: 500, item: 'str', itemMax: 255 }).int('hours', { min: 1, max: 168, def: 24 }).str('site', { max: 120 }).str('note', { max: 200 }).done();
    const r = gw.issueToken({ hosts: b.hosts, hours: b.hours, site: b.site || undefined, note: 'Deployment: ' + (b.note || b.hosts.length + ' Windows computer(s)') }, who);
    return { token: r.token, expires_at: r.expires_at, hosts: r.hosts, kind: r.kind };
  }
  return { view, createKey };
}

function registerAgentRollout(srv, app, X) {
  srv.route('GET', '/agents/rollout', (ctx) => { ctx.need('operator'); return X.view(); });
  srv.route('POST', '/agents/rollout/key', (ctx) => { ctx.need('admin'); return X.createKey(ctx.body, ctx.who); }, { maxBody: 65536 });
}

module.exports = { createAgentRollout, registerAgentRollout };
