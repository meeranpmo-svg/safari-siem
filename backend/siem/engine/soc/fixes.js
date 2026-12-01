// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * One-click fixes for APPROVED response actions ({P} = /api/soc). A playbook's automatable task becomes an approval request
 * (soc/cases.js); a DIFFERENT person approves it (four-eyes, approve:eng:soc). This module is the step after: carry the
 * approved action out, or hand it to the module that does it - never anything that was not approved.
 *   GET  {P}/soc/fixes                 operator  approved actions with how each is carried out here, and the settings
 *   PUT  {P}/soc/fixes/settings        admin     {block_list}  the FortiGate address-group list (fortimanager.access_lists,
 *                                                 kind address) the SOC blocks external IPs in                       audited
 *   POST {P}/soc/fixes/:id/run         operator  run an approved fw.block_ip: every external target IP is added to the
 *                                                 SOC block list on its FortiGates through the FortiGate allow / block change
 *                                                 (read first, written, read back, put back when not shown) - proposed in the
 *                                                 name of whoever requested the approval, approved in the name of whoever
 *                                                 approved it (the four-eyes already given), run by the person pressing Run;
 *                                                 a private IP or a list that is not an address group is refused      audited
 *   POST {P}/soc/fixes/:id/done        operator  {note} a person carried out an approved action elsewhere            audited
 * How each action is carried out (MODES): run here (fw.block_ip, when a block list is set), handed off (the page where the
 * platform does it with its own four-eyes: Falcon containment, AD account changes, Microsoft 365 sessions), or by a person.
 * The execution is recorded on the approval (execution{}), in the case timeline and the audit log.
 */
const { HttpError, wrap, audit, prefixOf } = require('./routeutil');
const { body } = require('../util/check');
const { isPrivate, parseIP } = require('../detect/ip');
const SC = require('../approvers/scopes');

const MODES = {
  'fw.block_ip': { mode: 'run', how: 'Added to the SOC block list (address group) on the FortiGates - read back, put back if not shown' },
  'fw.quarantine_host': { mode: 'handoff', page: 'fortigate-nac.html', how: 'Network Access Control: quarantine the endpoint (four-eyes there)' },
  'edr.isolate_host': { mode: 'handoff', page: 'crowdstrike.html', how: 'CrowdStrike Falcon: network-contain the host (four-eyes there)' },
  'edr.scan_host': { mode: 'handoff', page: 'crowdstrike.html', how: 'CrowdStrike Falcon: run a scan on the host' },
  'ad.disable_user': { mode: 'handoff', page: 'ad-manage.html', how: 'Active Directory: disable the account (four-eyes there)' },
  'ad.reset_password': { mode: 'handoff', page: 'ad-manage.html', how: 'Active Directory: require a password change at next logon (four-eyes there)' },
  'm365.revoke_sessions': { mode: 'person', how: 'Entra admin center → the user → Revoke sessions' },
  'm365.reset_mfa': { mode: 'person', how: 'Entra admin center → the user → Authentication methods → Require re-register MFA' },
  'm365.remove_inbox_rule': { mode: 'person', how: 'Exchange admin center → the mailbox → Manage mail flow / inbox rules' },
};
const ipOk = (v) => { const p = parseIP(String(v || '')); return !!p; };

function createFixes(deps) {
  const { state, cases } = deps;
  const C = state.collection('soc_fixes_cfg'), now = deps.now || Date.now, L = deps.log || { info() {}, warn() {} };
  const settings = () => Object.assign({ block_list: null }, C.get('settings') || {});
  const fmg = () => deps.fmgApi || null;
  const lists = () => ((deps.config && deps.config.fortimanager && deps.config.fortimanager.access_lists) || []);
  function modeOf(a) {
    const m = MODES[a.action_id] || { mode: 'person', how: 'Carried out by a person - mark it done with what was done' };
    if (m.mode === 'run') { const s = settings(), Lb = lists().find((x) => x.id === s.block_list && x.kind === 'address');
      if (!fmg() || !Lb) return { mode: 'person', how: 'Set the SOC block list (an address-group allow / block list on FortiGate Administration) to run this from here; until then a person blocks it', setup: true }; }
    return m;
  }
  function view() {
    const L2 = cases.approvals.list({ status: 'approved' }).map((a) => Object.assign({ id: a.id, case_id: a.case_id, action_id: a.action_id, title: a.title, targets: a.targets || [], target_type: a.target_type,
      requested_by: a.requested_by, decided_by: a.decided_by, decided_at: a.decided_at, execution: a.execution && typeof a.execution === 'object' ? a.execution : null }, { fix: modeOf(a) }));
    return { fixes: L2, settings: settings(), lists: lists().filter((x) => x.kind === 'address').map((x) => ({ id: x.id, label: x.label || x.target, adom: x.adom })),
      note: 'Only approved actions appear here. A fix runs in the name of the person who requested it and the person who approved it; nothing runs without an approval.' };
  }
  function must(id) { const a = cases.approvals.get(id); if (!a) throw new HttpError(404, 'approval ' + id + ' not found'); if (a.status !== 'approved') throw new HttpError(409, id + ' is ' + a.status + ' - only an approved action is carried out');
    if (a.execution && typeof a.execution === 'object' && a.execution.status === 'done') throw new HttpError(409, id + ' was already carried out'); return a; }
  async function run(id, who) {
    const a = must(id);
    if (!SC.isHuman(who.user)) throw new HttpError(403, 'a person runs a fix, not a service or AI identity');
    const m = modeOf(a); if (m.mode !== 'run') throw new HttpError(409, a.title + ' is not run from here: ' + m.how);
    const F = fmg(), Lb = lists().find((x) => x.id === settings().block_list);
    const ips = (a.targets || []).map(String).filter((x) => ipOk(x));
    const bad = ips.filter((x) => isPrivate(x)); if (bad.length) throw new HttpError(400, 'targets: ' + bad.join(', ') + ' are internal addresses - an internal host is quarantined, not blocked');
    if (!ips.length) throw new HttpError(400, 'targets: no external IP address in this approval');
    const devs = ((F.fleet() || {}).devices || []).filter((d) => (Lb.adom === 'standalone' ? d.via === 'direct' : d.adom === Lb.adom)).map((d) => d.name);
    if (!devs.length) throw new HttpError(409, 'no FortiGate in ' + (Lb.adom === 'standalone' ? 'the standalone FortiGates' : 'ADOM ' + Lb.adom) + ' to apply the block list on');
    const results = [];
    for (const ip of ips.slice(0, 20)) {
      try {
        const reason = 'SOC response ' + a.id + ' (case ' + a.case_id + '): ' + a.title + ' - approved by ' + a.decided_by;
        const c = F.propose({ type: 'access-list', list: Lb.id, op: 'add', value: ip, devices: devs, reason, requested_by: a.requested_by }, a.requested_by || 'system');
        F.decide(c.id, 'approved', a.decided_by, 'four-eyes given on SOC approval ' + a.id);
        const r = await F.run(c.id, who.user);
        results.push({ ip, change: c.id, status: r.status, error: r.error || null });
      } catch (e) { results.push({ ip, change: null, status: 'failed', error: String(e.message).slice(0, 200) }); }
    }
    const okAll = results.every((r) => r.status === 'done' || r.status === 'running');
    const ex = { status: okAll ? 'done' : 'failed', by: who.user, at: now(), how: 'FortiGate block list ' + (Lb.label || Lb.id), results };
    cases.approvals.recordExecution(a.id, ex, who.user);
    if (!okAll) L.warn('soc fix failed', { id: a.id, failed: results.filter((r) => r.status === 'failed').length });
    return Object.assign({}, cases.approvals.get(a.id), { fix: modeOf(a) });
  }
  function done(id, who, note) {
    const a = must(id); if (!SC.isHuman(who.user)) throw new HttpError(403, 'a person marks a fix done');
    cases.approvals.recordExecution(a.id, { status: 'done', by: who.user, at: now(), how: 'carried out by a person: ' + note }, who.user);
    return cases.approvals.get(a.id);
  }
  function setSettings(b) {
    if (b.block_list) { const Lb = lists().find((x) => x.id === b.block_list); if (!Lb) throw new HttpError(400, 'block_list: not one of the allow / block lists (' + lists().map((x) => x.id).join(', ') + ')'); if (Lb.kind !== 'address') throw new HttpError(400, 'block_list: must be an address group (kind address), not ' + Lb.kind); }
    C.put({ id: 'settings', block_list: b.block_list || null, at: now() }); return settings();
  }
  return { view, run, done, setSettings, modeOf };
}

function register(api, deps) {
  if (!deps.state || !deps.cases) return;
  const P = prefixOf(deps), X = createFixes(deps); deps.socFixes = X;
  const id = (ctx) => { const v = String(ctx.params.id || ''); if (!/^APR-\d{1,9}$/.test(v)) throw new HttpError(400, 'id: an approval id (APR-000001)'); return v; };
  const who = (ctx) => ({ user: ctx.user, role: ctx.role });
  api.route('GET', `${P}/soc/fixes`, wrap(deps, 'operator', () => X.view()));
  api.route('PUT', `${P}/soc/fixes/settings`, wrap(deps, 'admin', (ctx) => { const b = body(ctx.body).str('block_list', { max: 40 }).done(); const s = X.setSettings(b); audit(ctx, 'soc.fixes.settings', '', { block_list: s.block_list }); return s; }));
  api.route('POST', `${P}/soc/fixes/:id/run`, wrap(deps, 'operator', async (ctx) => { body(ctx.body).done(); const i = id(ctx), r = await X.run(i, who(ctx));
    audit(ctx, 'soc.fixes.run', i, { action: r.action_id, status: r.execution && r.execution.status, results: (r.execution && r.execution.results || []).map((x) => ({ ip: x.ip, change: x.change, status: x.status })) }); return r; }));
  api.route('POST', `${P}/soc/fixes/:id/done`, wrap(deps, 'operator', (ctx) => { const b = body(ctx.body).str('note', { required: true, max: 400 }).done(); const i = id(ctx), r = X.done(i, who(ctx), b.note);
    audit(ctx, 'soc.fixes.done', i, { action: r.action_id }); return r; }));
}

module.exports = { register, createFixes, MODES };
