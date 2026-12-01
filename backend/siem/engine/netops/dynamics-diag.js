// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Microsoft Dynamics 365 slowness - find the cause, propose the fix ({P} = /api/soc).
 *   GET  {P}/netops/dynamics/diagnose        operator  { verdict, causes[], measured, fixes, at }  (reads the FortiGate
 *                                                        configuration read-only, so each run is audited)
 *   PUT  {P}/netops/dynamics/settings        admin     {ssl_exempt_list}  the address-group allow / block list the SSL
 *                                                        inspection profile exempts (FortiGate Administration)  audited
 *   POST {P}/netops/dynamics/fix             operator  {fix: 'ssl-exempt'}  propose adding the organisation's Dynamics host
 *                                                        (from its synthetic check) and login.microsoftonline.com to that list - a FortiGate change plan a
 *                                                        DIFFERENT person approves; nothing is written here           audited
 * The evidence, all measured on this platform (nothing guessed):
 *   path        the synthetic checks of Dynamics (netops/synthetic.js): the network round trip and the service wait now
 *               against their own 7 days, availability, errors
 *   firewall    the FortiGates (fmg.js fleet): CPU / memory, SD-WAN members down or out of SLA (loss, latency)
 *   inspection  the FortiGate configuration (read-only): outbound accept rules whose SSL profile deep-inspects HTTPS and
 *               does not exempt Dynamics / Microsoft - a frequent cause of slow, large SaaS responses
 * diagnose() is built from pure parts (sslFindings, rank) so it is tested without a FortiGate.
 */
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { body } = require('../util/check');

const MS = /dynamics|microsoft|office|azure|windows\.net|microsoftonline|crm\d*\.|g-microsoft/i;
// outbound accept rules that deep-inspect HTTPS without exempting Microsoft: [{ device, policy, name, profile }]
function sslFindings(devices) {
  const out = [];
  for (const d of devices || []) {
    const S = d.sections || {}, profiles = new Map((S.ssl_profiles || []).map((p) => [p.name, p])), pols = S.policies || [];
    for (const p of pols) {
      if (String(p.action || '').toLowerCase() !== 'accept' || String(p.status || 'enable') === 'disable') continue;
      const prof = profiles.get(String(p['ssl-ssh-profile'] || '')); if (!prof) continue;
      const https = prof.https || {}, deep = String(https.status || prof['https-status'] || '').toLowerCase() === 'deep-inspection' || /deep/i.test(prof.name || '') && !https.status;
      if (!deep) continue;
      const ex = (prof['ssl-exempt'] || []).map((e) => [e['wildcard-fqdn'], e.address, e['fortiguard-category'], e.regex].filter(Boolean).join(' ')).join(' ');
      const dst = (p.dstaddr || []).map((x) => (x && x.name) || x).join(' ');
      if (MS.test(ex) || MS.test(dst)) continue;   // Microsoft exempted, or the rule is not the general internet rule
      out.push({ device: d.dev ? d.dev.name : d.device || '', policy: p.policyid, name: String(p.name || '').slice(0, 80), profile: prof.name });
    }
  }
  return out;
}
// the causes, most likely first, each with its evidence and fix
function rank({ dyn, fleet, ssl, now = Date.now() }) {
  const causes = [], w = (dyn && dyn.where) || {};
  if (!dyn) return { verdict: 'not-measured', causes: [{ id: 'not-measured', title: 'Dynamics 365 is not measured yet', confidence: 'certain', evidence: ['No Synthetic Monitoring check of Dynamics 365'],
    fixes: [{ kind: 'setup', title: 'Add the Dynamics 365 checks', steps: ['Synthetic Monitoring → Settings & checks → Ready-made: Microsoft Dynamics 365 → your address (e.g. yourorg.operations.dynamics.com)', 'The comparison with its own normal starts after about a day'] }] }] };
  const fw = (fleet && fleet.devices) || [], hot = fw.filter((d) => d.metrics && ((d.metrics.cpu || 0) >= 85 || (d.metrics.mem || 0) >= 88));
  const badLinks = []; for (const d of fw) for (const l of d.links || []) if (l.state === 'down' || l.sla_ok === false) badLinks.push({ device: d.name, member: l.member, state: l.state, loss: l.loss, latency: l.latency });
  const netSlow = w.verdict === 'network' || w.verdict === 'both', srvSlow = w.verdict === 'service' || w.verdict === 'both';
  if (dyn.down && dyn.down.length) causes.push({ id: 'unreachable', title: 'Dynamics 365 is not answering from here', confidence: 'high', evidence: dyn.down.map((c) => c.name + ': ' + ((c.last && c.last.error) || 'failing')),
    fixes: [{ kind: 'manual', title: 'Check the internet link, then Microsoft service health', steps: ['FortiGate Fleet → the HQ FortiGate: WAN links up, SD-WAN SLA', 'Microsoft 365 admin center → Service health (Dynamics 365 / Power Platform)'] }] });
  if (netSlow || badLinks.length) causes.push({ id: 'network-path', title: 'The network path to Microsoft is slower than usual', confidence: netSlow && badLinks.length ? 'high' : netSlow ? 'medium' : 'low',
    evidence: (netSlow ? ['Round trip ' + w.rtt_now + ' ms now, normally ' + w.rtt_base + ' ms'] : []).concat(badLinks.slice(0, 5).map((l) => l.device + ' ' + l.member + ': ' + (l.state === 'down' ? 'down' : 'out of SLA' + (l.loss != null ? ', ' + l.loss + ' % loss' : '') + (l.latency != null ? ', ' + Math.round(l.latency) + ' ms' : '')))),
    fixes: [{ kind: 'manual', title: 'Steer Dynamics over the best link (SD-WAN rule) and raise the bad link with the carrier', steps: ['FortiGate: Network → SD-WAN → Rules → Create: destination Internet Service "Microsoft-Dynamics.365" (or *.dynamics.com), strategy Lowest Cost (SLA), the health check that measures Microsoft', 'Open a ticket with the carrier for the member out of SLA, with the loss / latency shown here'] }] });
  if (hot.length) causes.push({ id: 'firewall-load', title: 'The FortiGate on the path is overloaded', confidence: 'medium', evidence: hot.map((d) => d.name + ': CPU ' + d.metrics.cpu + ' %, memory ' + d.metrics.mem + ' %'),
    fixes: [{ kind: 'manual', title: 'Reduce the load', steps: ['FortiGate Administration → the device: top sessions and the busiest rules', 'Check conserve mode and IPS / AV on high-volume rules'] }] });
  if (ssl && ssl.length) causes.push({ id: 'ssl-inspection', title: 'HTTPS to Dynamics is deep-inspected by the FortiGate', confidence: netSlow || srvSlow ? 'medium' : 'low',
    evidence: ssl.slice(0, 5).map((x) => x.device + ' rule ' + x.policy + (x.name ? ' "' + x.name + '"' : '') + ' uses ' + x.profile + ' (deep inspection) with no Microsoft exemption'),
    fixes: [{ kind: 'fortigate-change', fix: 'ssl-exempt', title: 'Exempt your Dynamics host and login.microsoftonline.com from SSL deep inspection', steps: ['Proposed here as a FortiGate change on the exemption list; a second person approves it on FortiGate Administration', 'Microsoft certificates are pinned and the traffic is trusted - deep inspection adds delay to large reports and can break sign-in'] }] });
  if (srvSlow) causes.push({ id: 'microsoft', title: 'Dynamics itself is answering slower than usual (Microsoft\'s side)', confidence: w.verdict === 'service' ? 'high' : 'medium', evidence: ['Service wait ' + w.wait_now + ' ms now, normally ' + w.wait_base + ' ms; the network round trip is ' + (netSlow ? 'also slower' : 'normal (' + w.rtt_now + ' ms)')],
    fixes: [{ kind: 'microsoft-ticket', title: 'Raise it with Microsoft / the Dynamics partner, with these figures', steps: ['Power Platform admin center → Help + support → New support request (Dynamics 365 Finance & Operations: Lifecycle Services → Support)', 'Attach: the times and figures on this page, the environment URL, the report name, when it started'] }] });
  if (!causes.length) causes.push({ id: 'inside-dynamics', title: 'The path and the front door are normal - the time is spent inside the report', confidence: w.verdict === 'normal' ? 'high' : 'low',
    evidence: [w.verdict === 'normal' ? 'Round trip ' + w.rtt_now + ' ms and service wait ' + w.wait_now + ' ms are as usual' : (w.text || 'still learning its normal')],
    fixes: [{ kind: 'manual', title: 'Speed the report up inside Dynamics', steps: ['Run payroll reports as a batch job (they then run on Microsoft\'s servers without the user waiting)', 'Narrow the report: one pay period / legal entity at a time', 'Lifecycle Services → Environment monitoring → SQL insights: the slow query; ask the partner (or the payroll ISV) to add the index / tune it', 'Heavy analytics: export to a reporting database (Synapse Link / Fabric) and report from there'] }] });
  const ord = { high: 0, medium: 1, low: 2, certain: 0 };
  causes.sort((a, b) => ord[a.confidence] - ord[b.confidence]);
  return { verdict: causes[0].id, causes };
}

function createDynDiag(deps) {
  const C = deps.state.collection('dyn_diag'), now = deps.now || Date.now, L = deps.log || { warn() {} };
  const settings = () => Object.assign({ ssl_exempt_list: null }, C.get('settings') || {});
  const lists = () => ((deps.config && deps.config.fortimanager && deps.config.fortimanager.access_lists) || []);
  function dynFromSynthetic() {
    const SY = deps.syntheticInstance; if (!SY || !SY.view) return null;
    const host = (u) => { try { return new URL(u).hostname; } catch (e) { return ''; /* not a URL */ } };
    const D = (SY.view().checks || []).filter((c) => /dynamics 365/i.test(c.app || '') || /\.dynamics\.com$/i.test(host(c.url))); if (!D.length) return null;
    const front = D.find((c) => /\.dynamics\.com$/i.test(host(c.url))) || D[0];
    return { front: { name: front.name, host: host(front.url), status: front.status, d1: front.d1 ? front.d1.uptime_pct : null, last: front.last }, where: front.where || {}, down: D.filter((c) => c.status === 'down'), checks: D.length };
  }
  async function diagnose() {
    const dyn = dynFromSynthetic(), F = deps.fmgApi; let fleet = null, ssl = [], cfgRead = 'no FortiGate connected';
    if (F && F.status && F.status().configured) {
      try { fleet = F.fleet(); } catch (e) { L.warn('dynamics diag: fleet not read', { err: String(e.message).slice(0, 200) }); }
      if (typeof F.readAudit === 'function') { try { const R = await F.readAudit(); ssl = sslFindings(R); cfgRead = R.length + ' FortiGate configuration(s) read'; } catch (e) { cfgRead = 'the FortiGate configuration could not be read: ' + String(e.message).slice(0, 160); } }
    }
    const r = rank({ dyn, fleet, ssl, now: now() });
    const s = settings(), list = lists().find((x) => x.id === s.ssl_exempt_list && x.kind === 'address');
    for (const c of r.causes) for (const f of c.fixes) if (f.fix === 'ssl-exempt') f.can_propose = !!list, f.needs = list ? null : 'An administrator picks the SSL-exemption address group below (FortiGate Administration → Allow / block lists first)';
    const out = Object.assign({ at: new Date(now()).toISOString(), measured: { dynamics: dyn ? { front: dyn.front, where: dyn.where, checks: dyn.checks } : null, fortigates: fleet ? (fleet.devices || []).length : 0, configuration: cfgRead }, settings: s,
      lists: lists().filter((x) => x.kind === 'address').map((x) => ({ id: x.id, label: x.label || x.target, adom: x.adom })) }, r);
    C.put({ id: 'last', at: out.at, verdict: out.verdict, causes: out.causes.map((c) => ({ id: c.id, title: c.title, confidence: c.confidence, evidence: c.evidence })) });
    return out;
  }
  function proposeFix(fix, who) {
    if (fix !== 'ssl-exempt') throw new HttpError(400, 'fix: ssl-exempt');
    const F = deps.fmgApi, s = settings(), Lb = lists().find((x) => x.id === s.ssl_exempt_list && x.kind === 'address');
    if (!F || !Lb) throw new HttpError(409, 'An administrator picks the SSL-exemption address group first');
    const devs = ((F.fleet() || {}).devices || []).filter((d) => (Lb.adom === 'standalone' ? d.via === 'direct' : d.adom === Lb.adom)).map((d) => d.name);
    if (!devs.length) throw new HttpError(409, 'no FortiGate for that list');
    // the exact hosts (an address group holds host names, not wildcards): the Dynamics environment the checks measure, and the sign-in
    const dyn = dynFromSynthetic(); if (!dyn || !/\.dynamics\.com$/i.test(dyn.front.host)) throw new HttpError(409, 'add the Dynamics 365 check first (Synthetic Monitoring) - its address is the host exempted');
    return [dyn.front.host, 'login.microsoftonline.com'].map((v) => F.propose({ type: 'access-list', list: Lb.id, op: 'add', value: v, devices: devs, reason: 'Dynamics 365 slowness: exempt ' + v + ' from SSL deep inspection (Dynamics diagnosis)', requested_by: null }, who.user));
  }
  function setSettings(b) {
    if (b.ssl_exempt_list) { const Lb = lists().find((x) => x.id === b.ssl_exempt_list); if (!Lb) throw new HttpError(400, 'ssl_exempt_list: not one of the allow / block lists'); if (Lb.kind !== 'address') throw new HttpError(400, 'ssl_exempt_list: must be an address group, not ' + Lb.kind); }
    C.put({ id: 'settings', ssl_exempt_list: b.ssl_exempt_list || null, at: now() }); return settings();
  }
  const last = () => C.get('last') || null;
  return { diagnose, proposeFix, setSettings, last };
}

function register(api, deps) {
  if (!deps.state) return;
  const P = prefixOf(deps), X = createDynDiag(deps); deps.dynDiag = X;
  api.route('GET', `${P}/netops/dynamics/diagnose`, wrap(deps, 'operator', async (ctx) => { const r = await X.diagnose(); audit(ctx, 'netops.dynamics.diagnose', '', { verdict: r.verdict, causes: r.causes.map((c) => c.id) }); return r; }));
  api.route('PUT', `${P}/netops/dynamics/settings`, wrap(deps, 'admin', (ctx) => { const b = body(ctx.body).str('ssl_exempt_list', { max: 40 }).done(); const s = X.setSettings(b); audit(ctx, 'netops.dynamics.settings', '', s); return s; }));
  api.route('POST', `${P}/netops/dynamics/fix`, wrap(deps, 'operator', (ctx) => { const b = body(ctx.body).oneOf('fix', ['ssl-exempt'], { required: true }).done(); const r = X.proposeFix(b.fix, { user: ctx.user, role: ctx.role });
    audit(ctx, 'netops.dynamics.fix.propose', '', { fix: b.fix, changes: r.map((c) => c.id) }); return { changes: r.map((c) => ({ id: c.id, title: c.title, status: c.status })) }; }));
}

module.exports = { register, createDynDiag, sslFindings, rank };
