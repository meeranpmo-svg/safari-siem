// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Baseline-hardening snapshots ({P} = /api/soc). Read by IT Asset Management's baseline scan as system:itam-hardening.
 *   GET {P}/hardening/snapshots[?host=][&dc=1]   analyst  { available, hosts[{host, ip, at, received, agent_version, settings}],
 *                                                  stats{hosts, rejected} }   every read audited
 *     dc=1: only domain controllers (settings.os.domain_role 4 / 5) - what ITAM's Directory users card needs, instead of every host
 * Analyst and above: a snapshot describes how a server is defended (which protections are off) - not for every viewer.
 * The snapshots themselves arrive with the agent's events (POST /ingest/<src>, the source's token) - no route here writes.
 */
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { body } = require('../util/check');

function register(api, deps) {
  const P = prefixOf(deps);
  api.route('GET', `${P}/hardening/snapshots`, wrap(deps, 'analyst', (ctx) => {
    const q = body(ctx.query || {}).str('host', { max: 253 }).oneOf('dc', ['0', '1']).done();
    const H = deps.hardening;
    if (!H) return { available: false, reason: 'the hardening snapshot store is not running on the SIEM', hosts: [] };
    let hosts = H.list();
    if (q.host) { const one = H.get(q.host); if (!one) throw new HttpError(404, 'no hardening snapshot for ' + q.host); hosts = [one]; }
    if (q.dc === '1') hosts = hosts.filter((h) => h && h.settings && h.settings.os && Number(h.settings.os.domain_role) >= 4);
    audit(ctx, 'hardening.snapshots.read', q.host || (q.dc === '1' ? 'domain controllers' : 'all'), { hosts: hosts.length });
    return { available: true, hosts, stats: H.stats() };
  }));
}

module.exports = { register };
