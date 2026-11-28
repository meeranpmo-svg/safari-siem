// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * LDAPS clients of the domain controllers (ui/ldaps-clients.html) - the inventory a change to the domain controllers' LDAPS certificate
 * needs FIRST: every system that talks to them over secure LDAP trusts today's certificate (or its CA) and fails when it changes, unless
 * it trusts the new one first. It changes NOTHING: it lists, and people record who owns each client and what was done.
 *
 * Evidence (each client keeps where it was seen):
 *   siem     network traffic already in the SIEM (FortiGate traffic, NetFlow, Windows network events ...) to a domain controller on
 *            636 / 3269 (LDAPS, Global Catalog over SSL) - and 389 / 3268, listed apart as "check": StartTLS there uses the same
 *            certificate. Traffic that never crosses a firewall or a flow exporter (same subnet) is not seen here
 *   dc       a READ-ONLY PowerShell read-out run on each domain controller (Get-NetTCPConnection on those ports, sampled for hours,
 *            names from DNS) and uploaded by an administrator - sees every client, same subnet too
 *   manual   added by a person (an appliance known to use LDAPS, a system seen nowhere yet)
 * Each client: owner, the action (import the new root / point it elsewhere / retire it / not affected) and its status (open,
 * in progress, done, verified). "Verified" is set by a DIFFERENT person than the one who marked it done. Ready for the switch =
 * the SIEM looked, every domain controller's read-out is in, and no LDAPS client is left open.
 *
 *   GET  {P}/ldaps-clients                 analyst   the inventory, readiness, coverage
 *   PUT  {P}/ldaps-clients/settings        admin     {dcs:[{name, ip}], days}                         audited
 *   POST {P}/ldaps-clients/scan            operator  look in the SIEM for the last <days> days         audited
 *   GET  {P}/ldaps-clients/script          admin     the read-only domain controller read-out (PowerShell) audited
 *   POST {P}/ldaps-clients/readout         admin     {readout} - the JSON the script wrote             audited
 *   POST {P}/ldaps-clients/client          operator  {ip, name?, owner?, action?, status?, note?}     audited (adds a manual one)
 *   POST {P}/ldaps-clients/client/remove   admin     {ip} - a manual entry only                         audited
 */
const ZYB_ORG = require('../util/brand');
const { body, isIp } = require('../util/check');

const DAY = 864e5;
const SECURE = [636, 3269], PLAIN = [389, 3268], PORTS = SECURE.concat(PLAIN);
const ACTIONS = ['unknown', 'import-root', 'point-elsewhere', 'retire', 'not-affected'];
const STATUSES = ['open', 'in-progress', 'done', 'verified'];
const FQDN = /^(?=.{3,253}$)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/;
const err = (status, msg) => Object.assign(new Error(msg), { status });
const s = (v, m = 200) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, m);
const isHuman = (u) => { const x = String(u || '').trim(); return !!x && !/^(?:(?:system|duty|core|ai|svc|service|agent|bot|zyb)(?:[:._@-]|$)|sentra-(?:siem|itam)(?:[:._@-]|$))/i.test(x); };
const LOOP = /^(127\.|::1$|0\.0\.0\.0$|::$)/;

// ---- the read-only domain controller read-out
const SCRIPT = [
  '# Sentra - LDAPS clients read-out. READ ONLY: it lists connections to this domain controller on the LDAP ports and changes nothing.',
  '# Run on each domain controller in PowerShell (as an administrator), leave it running for the hours given, then upload the JSON it',
  '# writes on the LDAPS Clients page. Short connections are caught more often with a shorter -EverySeconds.',
  'param([int]$Hours = 24, [int]$EverySeconds = 30, [string]$Out = "$env:TEMP\\sentra-ldaps-clients-$env:COMPUTERNAME.json")',
  '$ErrorActionPreference = "Stop"',
  '$ports = 636, 3269, 389, 3268',
  '$seen = @{}',
  '$end = (Get-Date).AddHours($Hours)',
  'Write-Host "Sampling LDAP connections every $EverySeconds s until $end - leave this window open."',
  'while ((Get-Date) -lt $end) {',
  '  $now = (Get-Date).ToUniversalTime().ToString("o")',
  '  Get-NetTCPConnection -State Established -LocalPort $ports -ErrorAction SilentlyContinue | ForEach-Object {',
  '    $k = "$($_.RemoteAddress)|$($_.LocalPort)"',
  '    if (-not $seen.ContainsKey($k)) { $seen[$k] = [ordered]@{ remote = $_.RemoteAddress; port = $_.LocalPort; first = $now; last = $now; samples = 0 } }',
  '    $seen[$k].last = $now; $seen[$k].samples++',
  '  }',
  '  Start-Sleep -Seconds $EverySeconds',
  '}',
  '$names = @{}',
  'foreach ($v in $seen.Values) { if (-not $names.ContainsKey($v.remote)) { try { $names[$v.remote] = [System.Net.Dns]::GetHostEntry($v.remote).HostName } catch { $names[$v.remote] = "" } } }',
  '$rows = foreach ($v in $seen.Values) { [ordered]@{ remote = $v.remote; name = $names[$v.remote]; port = $v.port; first = $v.first; last = $v.last; samples = $v.samples } }',
  '[ordered]@{ generated_by = "sentra-ldaps-clients"; version = 1; dc = ([System.Net.Dns]::GetHostByName($env:COMPUTERNAME)).HostName.ToLower(); at = (Get-Date).ToUniversalTime().ToString("o"); hours = $Hours; every_seconds = $EverySeconds; connections = @($rows) } | ConvertTo-Json -Depth 4 | Set-Content -Path $Out -Encoding UTF8',
  'Write-Host "Written $Out - upload it on the LDAPS Clients page."',
].join('\n');

function cleanReadout(j) {
  if (!j || typeof j !== 'object' || Array.isArray(j)) throw err(400, 'readout: not the read-out - upload the JSON the script wrote');
  if (j.generated_by !== 'sentra-ldaps-clients') throw err(400, 'readout: not written by the LDAPS clients read-out script');
  const dc = s(j.dc, 253).toLowerCase(); if (!FQDN.test(dc)) throw err(400, 'readout: dc must be the domain controller\'s full name');
  const at = Date.parse(j.at); if (!Number.isFinite(at)) throw err(400, 'readout: at is not a date');
  const C = Array.isArray(j.connections) ? j.connections : j.connections && typeof j.connections === 'object' ? [j.connections] : [];
  if (C.length > 5000) throw err(400, 'readout: more than 5000 connections - run it for fewer hours');
  const connections = [];
  for (const c of C) {
    const ip = s(c && c.remote, 45).replace(/^::ffff:/i, ''), port = Number(c && c.port);
    if (!isIp(ip) || !PORTS.includes(port) || LOOP.test(ip)) continue;
    const name = s(c.name, 253).toLowerCase();
    connections.push({ ip, port, name: FQDN.test(name) ? name : '', first: Date.parse(c.first) || at, last: Date.parse(c.last) || at, samples: Math.max(1, Math.min(1e6, Number(c.samples) || 1)) });
  }
  return { dc, at: new Date(at).toISOString(), hours: Math.max(0, Math.min(720, Number(j.hours) || 0)), every_seconds: Math.max(0, Math.min(3600, Number(j.every_seconds) || 0)), connections };
}

// ---- the inventory: one row per client address, from every source
function build({ settings = {}, scan = null, readouts = {}, edits = {}, now = Date.now() } = {}) {
  const dcs = settings.dcs || [], dcIps = new Set(dcs.map((d) => d.ip).filter(Boolean)), byIp = {};
  const dcOf = (ip, name) => { const d = dcs.find((x) => x.ip === ip || (name && x.name === name)); return d ? d.name : name || ip; };
  const row = (ip) => byIp[ip] || (byIp[ip] = { ip, name: '', dcs: new Set(), ports: new Set(), sources: new Set(), first: null, last: null, seen: 0 });
  const touch = (r, first, last) => { if (first && (!r.first || first < r.first)) r.first = first; if (last && (!r.last || last > r.last)) r.last = last; };
  for (const x of (scan && scan.rows) || []) { const r = row(x.ip); r.sources.add('siem'); x.dcs.forEach((d) => r.dcs.add(dcOf(d))); x.ports.forEach((p) => r.ports.add(p)); if (!r.name && x.name) r.name = x.name; r.seen += x.count; touch(r, x.first, x.last); }
  for (const [dc, ro] of Object.entries(readouts)) for (const c of ro.connections) { const r = row(c.ip); r.sources.add('dc'); r.dcs.add(dc); r.ports.add(c.port); if (c.name) r.name = c.name; r.seen += c.samples; touch(r, c.first, c.last); }
  for (const [ip, e] of Object.entries(edits)) { if (e.manual) { const r = row(ip); r.sources.add('manual'); } }
  const platform = String(ZYB_ORG.platform_ip || '');
  const clients = Object.values(byIp).filter((r) => !dcIps.has(r.ip)).map((r) => {
    const e = edits[r.ip] || {}, ports = [...r.ports].sort((a, b) => a - b), secure = ports.some((p) => SECURE.includes(p)), manual = r.sources.has('manual');
    const isPlatform = !!platform && r.ip === platform;
    const kind = secure || (manual && !ports.length) ? 'ldaps' : 'check';
    const action = e.action || (isPlatform ? 'not-affected' : 'unknown'), status = e.status || (isPlatform ? 'done' : 'open');
    const settled = action === 'not-affected' || status === 'done' || status === 'verified';
    return { ip: r.ip, name: e.name || r.name || '', kind, why: kind === 'ldaps' ? 'uses LDAPS (' + (ports.filter((p) => SECURE.includes(p)).join(', ') || 'added by hand') + '): it trusts today\'s certificate' : 'uses LDAP ' + ports.join(', ') + ': affected only if it uses StartTLS - check its settings',
      dcs: [...r.dcs].sort(), ports, sources: [...r.sources].sort(), first: r.first ? new Date(r.first).toISOString() : null, last: r.last ? new Date(r.last).toISOString() : null, seen: r.seen,
      owner: e.owner || '', action, status, note: e.note || '', platform: isPlatform, manual, settled, done_by: e.done_by || null, verified_by: e.verified_by || null, updated_by: e.by || null, updated_at: e.at || null };
  }).sort((a, b) => (a.settled - b.settled) || (a.kind === b.kind ? 0 : a.kind === 'ldaps' ? -1 : 1) || b.seen - a.seen || a.ip.localeCompare(b.ip));
  const read = dcs.filter((d) => readouts[d.name]), L = clients.filter((c) => c.kind === 'ldaps'), C = clients.filter((c) => c.kind === 'check');
  const open = L.filter((c) => !c.settled).length, openCheck = C.filter((c) => !c.settled).length;
  const kpis = { clients: clients.length, ldaps: L.length, check: C.length, open, open_check: openCheck, verified: clients.filter((c) => c.status === 'verified').length, dcs: dcs.length, dcs_read: read.length };
  const blockers = [];
  if (!dcs.length) blockers.push('Add the domain controllers in the settings.');
  if (!scan) blockers.push('Look in the SIEM (Look now).');
  else if (scan.hint) blockers.push(scan.hint);
  else if (scan.error) blockers.push('The SIEM search failed: ' + scan.error);
  for (const d of dcs) if (!readouts[d.name]) blockers.push('Run the read-out on ' + d.name + ' and upload it - traffic on its own subnet is seen only that way.');
  if (open) blockers.push(open + ' LDAPS client(s) still open - each needs an owner, an action and done.');
  if (openCheck) blockers.push(openCheck + ' LDAP client(s) to check for StartTLS.');
  const stale = Object.entries(readouts).filter(([, r]) => now - Date.parse(r.at) > 14 * DAY).map(([d]) => d);
  for (const d of stale) blockers.push('The read-out of ' + d + ' is older than 14 days - run it again before the switch.');
  return { ready: dcs.length > 0 && !!scan && !scan.error && read.length === dcs.length && !open && !openCheck && !stale.length, blockers, kpis, clients,
    dcs: dcs.map((d) => Object.assign({}, d, { readout_at: readouts[d.name] ? readouts[d.name].at : null, readout_hours: readouts[d.name] ? readouts[d.name].hours : null, connections: readouts[d.name] ? readouts[d.name].connections.length : 0 })),
    scan: scan ? { at: scan.at, by: scan.by, days: scan.days, events: scan.events, error: scan.error || null, capped: !!scan.capped, hint: scan.hint || '' } : null, actions: ACTIONS, statuses: STATUSES, platform_ip: platform || null };
}

function createLdapsClients({ state, log, now, search } = {}) {
  const L = log || { info() {}, warn() {}, error() {} }, NOW = now || Date.now, iso = () => new Date(NOW()).toISOString();
  const C = state.collection('ldaps_clients');
  const get = (id, d) => (C.get(id) || {}).v || d;
  const put = (id, v) => C.put({ id, v, at: iso() });
  const settings = () => get('settings', { dcs: [], days: 14 });
  const view = () => build({ settings: settings(), scan: get('scan', null), readouts: get('readouts', {}), edits: get('edits', {}), now: NOW() });

  function setSettings(b0) {
    const b = body(b0 || {}).list('dcs', { required: true, max: 20 }).int('days', { min: 1, max: 30, def: 14 }).done();
    const dcs = b.dcs.map((d, i) => {
      if (!d || typeof d !== 'object' || Array.isArray(d)) throw err(400, 'dcs[' + i + ']: {name, ip}');
      const name = s(d.name, 253).toLowerCase(), ip = s(d.ip, 45);
      if (!FQDN.test(name)) throw err(400, 'dcs[' + i + '].name: the domain controller\'s full name (dc01.corp.local)');
      if (!isIp(ip)) throw err(400, 'dcs[' + i + '].ip: an IP address');
      return { name, ip };
    });
    if (new Set(dcs.map((d) => d.name)).size !== dcs.length || new Set(dcs.map((d) => d.ip)).size !== dcs.length) throw err(400, 'dcs: a domain controller is listed twice');
    const v = { dcs, days: b.days }; put('settings', v); return v;
  }

  // look in the SIEM: connections to a domain controller on the LDAP ports, grouped by client
  async function scan(who) {
    const st = settings(); if (!st.dcs.length) throw err(409, 'add the domain controllers in the settings first');
    if (!search || typeof search.fetchEvents !== 'function') throw err(503, 'the event store is not available');
    const t = NOW(), from = t - st.days * DAY, dcQ = 'dst_ip:(' + st.dcs.map((d) => d.ip).join(' OR ') + ')', q = 'dst_port:(' + PORTS.join(' OR ') + ') AND ' + dcQ, LIMIT = 500000;   // inside ( ) a space means AND: OR is spelt out
    let ev; try { ev = await search.fetchEvents({ q, from, to: t, limit: LIMIT }); }
    catch (e) { L.warn('ldaps-clients: SIEM search failed', { err: s(e.message, 120) }); const v = { at: iso(), by: who, days: st.days, events: 0, rows: [], error: 'the search failed (' + s(e.message, 100) + ')' }; put('scan', v); return view(); }
    const dcIp = new Set(st.dcs.map((d) => d.ip)), by = {};
    for (const e of ev) {
      const src = String(e.src_ip || ''), dst = String(e.dst_ip || ''), port = Number(e.dst_port);
      if (!isIp(src) || LOOP.test(src) || !dcIp.has(dst) || !PORTS.includes(port)) continue;
      const f = e.fields || {}, r = by[src] || (by[src] = { ip: src, name: '', dcs: new Set(), ports: new Set(), count: 0, first: e.ts, last: e.ts });
      r.dcs.add(dst); r.ports.add(port); r.count++; if (e.ts < r.first) r.first = e.ts; if (e.ts > r.last) r.last = e.ts;
      const n = s(f.srcname || f.src_hostname || e.src_host || '', 253).toLowerCase(); if (!r.name && n) r.name = n;
    }
    const rows = Object.values(by).map((r) => ({ ip: r.ip, name: r.name, dcs: [...r.dcs], ports: [...r.ports], count: r.count, first: r.first, last: r.last }));
    // nothing on the LDAP ports: say why - no traffic to the DCs logged at all, or traffic on other ports only
    let hint = '';
    if (!rows.length) {
      let any = []; try { any = await search.fetchEvents({ q: dcQ, from, to: t, limit: 50000 }); } catch (e) { any = []; L.warn('ldaps-clients: SIEM search (any port) failed', { err: s(e.message, 120) }); }
      const ports = {}, srcs = {}; for (const e of any) { if (e.dst_port) ports[e.dst_port] = (ports[e.dst_port] || 0) + 1; const k = s(e.src_type || 'unknown', 30); srcs[k] = (srcs[k] || 0) + 1; }
      const top = (o) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, n]) => k + ' (' + n + ')').join(', ');
      hint = !any.length ? 'The SIEM holds no traffic at all to the domain controllers in the last ' + st.days + ' days: the firewall between the clients and the domain controllers does not log these sessions (FortiGate: Log Allowed Traffic = All Sessions on the policies to the domain controllers, with the logs sent to the SIEM), or the clients sit on the domain controllers\' own subnet. The domain controller read-outs see every client either way.'
        : 'The SIEM holds ' + any.length + ' event(s) to the domain controllers (ports ' + top(ports) + '; from ' + top(srcs) + ') but none on 389, 636, 3268 or 3269: the policies carrying LDAP may log security events only - set Log Allowed Traffic = All Sessions on them. The domain controller read-outs see every client either way.';
    }
    put('scan', { at: iso(), by: who, days: st.days, events: ev.length, capped: ev.length >= LIMIT, rows, hint });
    return view();
  }

  function uploadReadout(b0) {
    const b = body(b0 || {}).str('readout', { required: true, max: 3000000 }).done();
    let j; try { j = JSON.parse(b.readout.replace(/^﻿/, '')); } catch (e) { throw err(400, 'readout: not JSON - upload the file the script wrote'); }
    const x = cleanReadout(j);
    if (Date.parse(x.at) > NOW() + DAY) throw err(400, 'readout: dated in the future');
    const st = settings(); if (!st.dcs.some((d) => d.name === x.dc)) throw err(409, 'readout: ' + x.dc + ' is not one of the domain controllers in the settings - add it first');
    const all = get('readouts', {}); all[x.dc] = x; put('readouts', all);
    return { dc: x.dc, at: x.at, connections: x.connections.length };
  }

  // a person records what is known and done about a client; a manual one is added when the address was seen nowhere
  function setClient(b0, who) {
    if (!isHuman(who)) throw err(403, 'a person records the inventory');
    const b = body(b0 || {}).str('ip', { required: true, max: 45 }).str('name', { max: 253 }).str('owner', { max: 120 }).oneOf('action', ACTIONS).oneOf('status', STATUSES).str('note', { max: 500 }).done();
    if (!isIp(b.ip) || LOOP.test(b.ip)) throw err(400, 'ip: the client\'s IP address');
    if (b.name && !FQDN.test(b.name.toLowerCase()) && !/^[A-Za-z0-9 ._()-]{1,120}$/.test(b.name)) throw err(400, 'name: a host name or a short label');
    const v = view(), known = v.clients.find((c) => c.ip === b.ip), all = get('edits', {}), e = Object.assign({}, all[b.ip] || {});
    if (settings().dcs.some((d) => d.ip === b.ip)) throw err(400, 'ip: ' + b.ip + ' is a domain controller');
    if (!known) e.manual = true;
    for (const k of ['name', 'owner', 'action', 'note']) if (b[k] !== undefined) e[k] = b[k];
    if (b.status !== undefined && b.status !== (e.status || (known && known.status) || 'open')) {
      if (b.status === 'verified') {
        const doneBy = e.done_by || (known && known.done_by);
        if (!doneBy) throw err(409, 'status: mark it done first - then a different person verifies');
        if (doneBy === who) throw err(409, 'status: ' + who + ' marked it done - a different person verifies');
        e.verified_by = who;
      }
      if (b.status === 'done') { if (!(e.action || (known && known.action) || 'unknown').match(/^(import-root|point-elsewhere|retire|not-affected)$/)) throw err(409, 'status: choose the action first'); e.done_by = who; delete e.verified_by; }
      if (b.status === 'open' || b.status === 'in-progress') { delete e.done_by; delete e.verified_by; }
      e.status = b.status;
    }
    e.by = who; e.at = iso(); all[b.ip] = e; put('edits', all);
    return { client: view().clients.find((c) => c.ip === b.ip), added: !known };
  }
  function removeClient(b0) {
    const b = body(b0 || {}).str('ip', { required: true, max: 45 }).done();
    const all = get('edits', {}); if (!all[b.ip] || !all[b.ip].manual) throw err(409, 'ip: only a client added by hand is removed - one seen in traffic stays');
    const was = view().clients.find((c) => c.ip === b.ip); if (was && was.sources.length > 1) throw err(409, 'ip: ' + b.ip + ' has since been seen in traffic - it stays');
    delete all[b.ip]; put('edits', all); return { removed: b.ip };
  }
  return { view, setSettings, scan, uploadReadout, setClient, removeClient, script: () => SCRIPT };
}

function register(api, deps) {
  if (!deps.state) return;
  const { wrap, audit, prefixOf } = require('../soc/routeutil');
  const P = prefixOf(deps);
  const X = deps.ldapsClients || createLdapsClients({ state: deps.state, log: deps.log, now: deps.now, search: deps.search });
  api.route('GET', `${P}/ldaps-clients`, wrap(deps, 'analyst', () => X.view()));
  api.route('PUT', `${P}/ldaps-clients/settings`, wrap(deps, 'admin', (ctx) => { const v = X.setSettings(ctx.body); audit(ctx, 'ldaps_clients.settings', 'domain-controllers', { dcs: v.dcs.map((d) => d.name), days: v.days }); return v; }));
  api.route('POST', `${P}/ldaps-clients/scan`, wrap(deps, 'operator', async (ctx) => { body(ctx.body || {}).done(); const v = await X.scan(ctx.user); audit(ctx, 'ldaps_clients.scan', 'siem', { events: v.scan && v.scan.events, clients: v.kpis.clients, error: v.scan && v.scan.error }); return v; }));
  api.route('GET', `${P}/ldaps-clients/script`, wrap(deps, 'admin', (ctx) => { audit(ctx, 'ldaps_clients.script', 'domain-controllers', {}); return { file: 'sentra-ldaps-clients-readout.ps1', script: X.script() }; }));
  api.route('POST', `${P}/ldaps-clients/readout`, wrap(deps, 'admin', (ctx) => { const r = X.uploadReadout(ctx.body); audit(ctx, 'ldaps_clients.readout', r.dc, { connections: r.connections, at: r.at }); return Object.assign(r, { view: X.view() }); }));
  api.route('POST', `${P}/ldaps-clients/client`, wrap(deps, 'operator', (ctx) => { const r = X.setClient(ctx.body, ctx.user); const c = r.client || {}; audit(ctx, r.added ? 'ldaps_clients.add' : 'ldaps_clients.update', c.ip, { owner: c.owner, action: c.action, status: c.status }); return r; }));
  api.route('POST', `${P}/ldaps-clients/client/remove`, wrap(deps, 'admin', (ctx) => { const r = X.removeClient(ctx.body); audit(ctx, 'ldaps_clients.remove', r.removed, {}); return r; }));
}

module.exports = { register, createLdapsClients, build, cleanReadout, SCRIPT, ACTIONS, STATUSES };
