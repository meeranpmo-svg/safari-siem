// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration - SD-WAN steering (engine/netops/fgt-sdwan.js + its plan types in engine/netops/fgt-manage.js) over a
// SYNTHETIC FortiOS (a LAN FortiGate), the poller's health checks and a fake ClickHouse of traffic logs: the configuration parsed
// across FortiOS 6.2 / 6.4 / 7.2 shapes; the steering map (the link each rule uses now and why, traffic per rule, the implicit
// rule); which way X goes (first-match, conditional rules, skipped rules); shadowed / dead / links-down flags; recommendations with
// their evidence and drafts; plan validation (400 naming the field: bad name, unknown member / application / ISDB / health check);
// roles incl. refused cases; four-eyes (proposer, asker of an AI proposal, AI identity refused); preview + rollback calls; changed
// since proposed → refused; read-back mismatch → rolled back; the impact estimate (counts only); audit records; the summary.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const SW = require('../engine/netops/fgt-sdwan');
const GM = require('../engine/netops/fgt-manage');
const { fakeApi } = require('./soc-fakes');
const FX = require('./fgt-sdwan-fixtures');

const ID = 'lan:fgt-br1';
function setup(o = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgtsd-')), state = createState({ dir }), secrets = path.join(dir, 'secrets.json');
  const fos = FX.fortios(o), C = FX.clickhouse(o), logs = [];
  const inv = [{ id: 'fgt-br1', name: 'FGT-BR-SYN', vendor: 'fortigate', ip: '192.0.2.1', site: 'Branch SYN' }];
  const snap = FX.snapshot(o);
  const netopsInstance = { inventory: { list: () => inv, get: (id) => inv.find((x) => x.id === id), credentials: () => ({ api: { token: 'ReadKeySynthetic0123456789', port: 8443 } }) }, poller: { snapshot: () => snap } };
  const log = { info: (m, x) => logs.push(JSON.stringify([m, x])), warn: (m, x) => logs.push(JSON.stringify([m, x])), error: (m, x) => logs.push(JSON.stringify([m, x])) };
  const deps = { state, config: { _paths: { secrets }, secrets: { netops: {} } }, log, now: () => FX.NOW, netopsInstance, fgtHttp: { getRaw: fos.getRaw }, ch: C.ch, noTimers: true };
  const api = fakeApi({ realRanks: true }); GM.register(api, deps); SW.register(api, deps);
  const call = (m, u, role, user, b) => api.call(m, '/api/soc/netops/fortigate-admin' + u, { role, user, body: b });
  return { api, call, fos, C, logs, deps, snap, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
const readNow = (s) => s.call('POST', '/sdwan/devices/' + ID + '/read', 'operator', 'omar.syn', {});

test('pure: the configuration across FortiOS 6.2 / 6.4 / 7.2 shapes', () => {
  const c72 = SW.parseConfig({ sdwan: { results: FX.sdwan72() } }, { version: 'v7.2.8' });
  assert.equal(c72.rules.length, 5); assert.equal(c72.members.length, 3); assert.deepEqual(c72.zones, ['virtual-wan-link']);
  assert.deepEqual(c72.rules[0].apps, [1001, 1002]); assert.deepEqual(c72.rules[0].health_check, ['HC-Internet']); assert.deepEqual(c72.rules[0].members, [1, 2]);
  assert.deepEqual(c72.rules[1].isdb, ['Microsoft-Office365']); assert.deepEqual(c72.rules[1].sla, [{ hc: 'HC-Internet', id: 1 }]);
  assert.deepEqual(c72.health_checks[0].server, ['192.0.2.53', '198.51.100.53']); assert.equal(c72.health_checks[0].sla[0].jitter, 30);
  assert.equal(c72.flags.hc_list, true); assert.equal(c72.flags.isdb_by_name, true);
  const c64 = SW.parseConfig({ sdwan: { results: [FX.sdwan64()] } }, { version: 'v6.4.12' });   // results as a one-element list
  assert.deepEqual(c64.rules[0].health_check, ['HC-Internet'], 'a 6.4 health-check string'); assert.equal(c64.flags.hc_list, false); assert.equal(c64.flags.isdb_by_name, true);
  assert.deepEqual(c64.zones, ['virtual-wan-link'], 'no zone table: the members\' zone');
  const c62 = SW.parseConfig({ sdwan: { results: FX.vwl62() } }, { version: 'v6.2.9', base: 'virtual-wan-link' });
  assert.deepEqual(c62.rules[1].isdb_ids, [327782]); assert.equal(c62.flags.isdb_by_name, false); assert.equal(c62.base, 'virtual-wan-link');
  const N = SW.parseNames({ apps: { results: FX.APPS }, isdb: { results: FX.ISDB } }); assert.equal(N.apps[1001].name, 'Microsoft.Teams'); assert.equal(N.isdb['microsoft-office365'].id, 327782);
  // nothing guessed from an empty or odd answer
  const e = SW.parseConfig({ sdwan: { results: {} } }, {}); assert.deepEqual([e.rules, e.members, e.health_checks], [[], [], []]);
  assert.equal(SW.parseConfig({ sdwan: { results: { service: [{ id: 'x' }, { id: 9, mode: 'weird' }] } } }).rules[0].mode, 'manual');
});

test('pure: first-match lookup, conditional rules, a rule with every link down skipped, shadowing', () => {
  const cfg = SW.parseConfig({ sdwan: { results: FX.sdwan72() } }, { version: '7.2.8' }), N = SW.parseNames({ apps: { results: FX.APPS }, isdb: { results: FX.ISDB } });
  const O = SW.parseObjects({ addresses: { results: FX.fortios().db['firewall/address'] }, addrgrps: { results: FX.fortios().db['firewall/addrgrp'] }, appgroups: { results: FX.fortios().db['application/group'] } });
  const live = (o) => [{ health_check: 'HC-Internet', member: 'wan1', state: o && o.wan1Down ? 'down' : 'up', latency_ms: 60, jitter_ms: 45, loss_pct: 2 }, { health_check: 'HC-Internet', member: 'wan2', state: o && o.wan2Down ? 'down' : 'up', latency_ms: 35, jitter_ms: 5, loss_pct: 0 }, { health_check: 'HC-Internet', member: 'lte1', state: 'down' }];
  const L = SW.linkState(cfg, live(), { wan1: 92 });
  const t = SW.lookup(cfg, O, N, L, 'Microsoft.Teams');
  assert.equal(t.rule.id, 1); assert.equal(t.link_now, 'wan2', 'best quality by jitter: wan2 (5 ms) over wan1 (45 ms)'); assert.match(t.why, /lowest jitter \(5 ms\)/);
  const z = SW.lookup(cfg, O, N, L, 'Zoom'); assert.equal(z.rule.id, 1);
  const m = SW.lookup(cfg, O, N, L, 'Microsoft-Office365'); assert.equal(m.rule.id, 2); assert.equal(m.link_now, 'wan2', 'lowest cost (SLA): wan1 is out of SLA 1 (jitter 45 > 30)');
  const ip = SW.lookup(cfg, O, N, L, '198.51.100.20'); assert.equal(ip.rule.id, 4); assert.equal(ip.link_now, 'wan2');
  assert.ok(ip.steps.find((s) => s.id === 1).result === 'conditional', 'an application rule against an IP: decided per session');
  assert.ok(ip.steps.find((s) => s.id === 5) === undefined, 'stops at the first match');
  const yt = SW.lookup(cfg, O, N, L, 'YouTube'); assert.equal(yt.rule, null, 'no rule: the implicit rule'); assert.match(yt.why, /implicit rule/);
  assert.equal(yt.steps.find((s) => s.id === 5).result, 'conditional', 'the guest rule matches only its source'); assert.match(yt.steps.find((s) => s.id === 5).why, /source GUEST-NET/);
  const isd = SW.lookup(cfg, O, N, L, '203.0.113.10', { isdb_for_ip: ['Microsoft-Office365'] }); assert.equal(isd.rule.id, 2, 'the IP the FortiGate matched to an ISDB service');
  const unk = SW.lookup(cfg, O, N, L, 'NoSuchApp'); assert.equal(unk.found, false); assert.match(unk.why, /No application or internet service/);
  assert.throws(() => SW.lookup(cfg, O, N, L, '<script>'), /q: an application/);
  // both links of rule 1 down: FortiOS skips it, the traffic goes on - to rule 3 (manual lte1, also down) and then the implicit rule
  const L2 = SW.linkState(cfg, live({ wan1Down: true, wan2Down: true }), {});
  const t2 = SW.lookup(cfg, O, N, L2, 'Microsoft.Teams'); assert.equal(t2.rule, null); assert.equal(t2.steps[0].result, 'skipped'); assert.match(t2.steps[0].why, /none of its links is alive/);
  // shadowing: rule 3 (Teams → lte1) never matches - rule 1 covers Teams
  const sh = SW.shadows(cfg, O, N); assert.deepEqual(sh[3], { by: 1, by_name: 'Voice-Teams' }); assert.equal(sh[4], undefined); assert.equal(sh[5], undefined, 'a source-restricted rule is not shadowed by an unrestricted one below it');
  const all = { id: 9, name: 'catch-all', status: 'enable', mode: 'manual', src: ['all'], dst: ['all'], users: [], groups: [], apps: [], app_groups: [], app_categories: [], isdb: [], isdb_ids: [], isdb_custom: [], isdb_groups: [], protocol: 0, start_port: 1, end_port: 65535, members: [1], zones: [], health_check: [], sla: [] };
  const cfg2 = Object.assign({}, cfg, { rules: [all].concat(cfg.rules) }), sh2 = SW.shadows(cfg2, O, N);
  assert.deepEqual(Object.keys(sh2).map(Number).sort(), [1, 2, 3, 4, 5], 'a catch-all (every source, every destination) at the top shadows every rule below it');
});

test('routes: roles, read with the READ key only, the steering map, PDPL (user names for operators, audited), lookup, summary', async () => {
  const s = setup(); try {
    assert.equal((await s.call('GET', '/sdwan/devices/' + ID, 'viewer', 'vera.syn')).status, 403, 'the map: analysts and above');
    assert.equal((await s.call('POST', '/sdwan/devices/' + ID + '/read', 'analyst', 'ana.syn', {})).status, 403, 'reading: operators');
    const nr = await s.call('GET', '/sdwan/devices/' + ID, 'analyst', 'ana.syn'); assert.equal(nr.body.read, false); assert.match(nr.body.note, /read-only REST API admin profile/);
    const sm0 = await s.call('GET', '/sdwan/summary', 'viewer', 'vera.syn'); assert.equal(sm0.body.configured, false); assert.match(sm0.body.note, /Read now/);
    const rd = await readNow(s); assert.equal(rd.status, 200, JSON.stringify(rd.body));
    assert.ok(s.fos.calls.every((c) => c.method === 'GET' && c.key === 'ReadKeySynthetic0123456789'), 'reading: GET with the READ key only');
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.sdwan.read' && a.target === ID));
    const v = (await s.call('GET', '/sdwan/devices/' + ID, 'analyst', 'ana.syn')).body;
    assert.equal(v.rules.length, 5); assert.equal(v.links.length, 3);
    assert.deepEqual(v.links.map((l) => l.state), ['up', 'up', 'down']); assert.equal(v.links[0].util_pct, 92);
    const r1 = v.rules[0]; assert.equal(r1.uses_now, 'wan2'); assert.equal(r1.mode_label, 'Best quality'); assert.deepEqual(r1.match.apps.map((a) => a.name), ['Microsoft.Teams', 'Zoom']);
    assert.equal(r1.traffic.sessions, 300); assert.equal(r1.traffic.users, 40, 'a user COUNT per rule'); assert.equal(r1.traffic.by_link[0].link, 'wan1');
    assert.ok(v.rules[2].flags.includes('shadowed') && v.rules[2].flags.includes('links-down') && v.rules[2].flags.includes('no-traffic-7d'));
    assert.ok(v.rules[3].flags.includes('no-traffic-7d') && !v.rules[4].flags.includes('no-traffic-7d'));
    assert.equal(v.implicit.traffic.sessions, 320, 'the implicit rule: SD-WAN members only (port5 is not a member)'); assert.deepEqual(v.implicit.apps.map((a) => a.app), ['YouTube', 'Windows.Update', 'Salesforce']);
    assert.equal(v.rules[4].match.users, 1, 'analysts get the COUNT of a rule\'s local users'); assert.ok(!JSON.stringify(v).includes('guest.user.syn'));
    assert.ok(!s.api.audits.some((a) => a.action === 'netops.fortigate.sdwan.view_named'));
    const vo = (await s.call('GET', '/sdwan/devices/' + ID, 'operator', 'omar.syn')).body; assert.deepEqual(vo.rules[4].match.users, ['guest.user.syn'], 'operators see the names');
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.sdwan.view_named' && a.user === 'omar.syn'), 'and that view is audited');
    assert.equal(v.kpis.links_down, 1); assert.equal(v.kpis.shadowed, 1); assert.equal(v.kpis.rules_links_bad, 1); assert.equal(v.kpis.implicit_apps, 3);
    // which way does X go (the IP asks the FortiGate's ISDB match with the read key)
    assert.equal((await s.call('GET', '/sdwan/devices/' + ID + '/lookup?q=YouTube', 'viewer', 'vera.syn')).status, 403);
    assert.equal((await s.call('GET', '/sdwan/devices/' + ID + '/lookup?q=', 'analyst', 'ana.syn')).status, 400);
    const lk = (await s.call('GET', '/sdwan/devices/' + ID + '/lookup?q=203.0.113.10', 'analyst', 'ana.syn')).body; assert.equal(lk.rule.id, 2); assert.deepEqual(lk.resolved.isdb_for_ip, ['Microsoft-Office365']);
    assert.ok(s.fos.calls.some((c) => c.path.startsWith('/api/v2/monitor/firewall/internet-service-match?ip=203.0.113.10')));
    // the fleet summary: counts only
    const sm = (await s.call('GET', '/sdwan/summary', 'viewer', 'vera.syn')).body; assert.equal(sm.configured, true); assert.equal(sm.kpis.read, 1); assert.equal(sm.kpis.links_down, 1); assert.equal(sm.kpis.shadowed, 1);
    assert.ok(!JSON.stringify(sm).includes('guest.user.syn'));
    // settings: administrators, validated, audited
    assert.equal((await s.call('PUT', '/sdwan/settings', 'operator', 'omar.syn', { rt_jitter_ms: 20 })).status, 403);
    assert.match((await s.call('PUT', '/sdwan/settings', 'admin', 'syed.syn', { busy_util_pct: 50, idle_util_pct: 60 })).body.error, /idle_util_pct/);
    assert.equal((await s.call('PUT', '/sdwan/settings', 'admin', 'syed.syn', { rt_jitter_ms: 'x' })).status, 400);
    assert.equal((await s.call('PUT', '/sdwan/settings', 'admin', 'syed.syn', { rt_jitter_ms: 20 })).body.settings.rt_jitter_ms, 20);
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.sdwan.settings'));
  } finally { s.done(); }
});

test('recommendations: each names its evidence and window, carries a draft, applies nothing', async () => {
  const s = setup(); try {
    await readNow(s); const writes0 = s.fos.calls.filter((c) => c.method !== 'GET').length;
    const v = (await s.call('GET', '/sdwan/devices/' + ID, 'analyst', 'ana.syn')).body, R = v.recommendations, k = (x) => R.find((r) => r.kind === x);
    const rt = k('realtime-quality'); assert.ok(rt, JSON.stringify(R.map((r) => r.kind)));
    assert.equal(rt.evidence.link, 'wan1'); assert.equal(rt.evidence.jitter_ms, 45); assert.equal(rt.evidence.alternative, 'wan2'); assert.equal(rt.evidence.window, '24 h'); assert.match(rt.evidence.basis, /latest health-check reading/);
    assert.deepEqual(rt.draft, { type: 'sdwan-rule-edit', rule_id: 1, mode: 'priority', lcf: 'jitter', links: ['wan2', 'wan1'], health_check: 'HC-Internet' });
    const bb = k('busy-bulk'); assert.equal(bb.evidence.util_pct, 92); assert.equal(bb.evidence.alternative, 'wan2'); assert.ok(bb.evidence.bulk_share_pct >= 20); assert.deepEqual(bb.draft.apps, [1003, 1004]);
    assert.equal(k('shadowed').draft.type, 'sdwan-rule-move'); assert.equal(k('links-down').evidence.rule, 3);
    assert.ok(R.some((r) => r.kind === 'dead' && r.evidence.rule === 4 && r.draft.status === 'disable'));
    const ib = k('implicit-bulk'); assert.deepEqual(ib.evidence.apps.map((a) => a.app), ['YouTube', 'Windows.Update']); assert.equal(ib.draft.type, 'sdwan-rule-create');
    assert.equal(R[0].severity, 'high', 'worst first');
    assert.equal(s.fos.calls.filter((c) => c.method !== 'GET').length, writes0, 'advisory: nothing written');
    // a draft is a valid plan once a person gives the reason
    const p = SW.plan(s.deps.state.collection('fgt_sdwan').get(ID), Object.assign({}, ib.draft, { reason: 'x' }), { via: 'lan' }); assert.equal(p.op, 'create');
    // no traffic logs: the logs are not judged (no "no traffic in 7 days"), the page says what to connect
    const s2 = setup({ noLogs: true }); try { await readNow(s2); const v2 = (await s2.call('GET', '/sdwan/devices/' + ID, 'analyst', 'ana.syn')).body;
      assert.equal(v2.traffic.configured, false); assert.match(v2.traffic.note, /Log Allowed Traffic: All Sessions/); assert.ok(v2.rules.every((r) => !r.flags.includes('no-traffic-7d')));
    } finally { s2.done(); }
    // the store down: the map still shows, the traffic says why
    const s3 = setup({ fail: true }); try { await readNow(s3); const v3 = (await s3.call('GET', '/sdwan/devices/' + ID, 'analyst', 'ana.syn')).body; assert.equal(v3.rules.length, 5); assert.match(v3.traffic.note, /could not be read now/); } finally { s3.done(); }
  } finally { s.done(); }
});

test('plans: validation names the field; the preview and the rollback (FortiOS REST, FortiOS 6.4, FortiManager device db)', async () => {
  const s = setup(); try {
    await readNow(s); const doc = s.deps.state.collection('fgt_sdwan').get(ID), lan = { via: 'lan' };
    const P = (x) => SW.plan(doc, x, lan);
    const base = { type: 'sdwan-rule-create', name: 'SaaS-primary', mode: 'sla', links: ['wan1', 'wan2'], isdb: ['Microsoft-Office365'], health_check: 'HC-Internet', sla_id: 1 };
    assert.throws(() => P(Object.assign({}, base, { name: 'x"; rm -rf' })), /^Error: name: letters, digits/);
    assert.throws(() => P(Object.assign({}, base, { name: 'Voice-Teams' })), /name: a rule named Voice-Teams already exists/);
    assert.throws(() => P(Object.assign({}, base, { links: ['wan9'] })), /links: wan9 is not an SD-WAN member of this FortiGate \(wan1, wan2, lte1\)/);
    assert.throws(() => P(Object.assign({}, base, { isdb: undefined, apps: [424242] })), /apps: 424242 is not an application id this FortiGate knows/);
    assert.throws(() => P(Object.assign({}, base, { isdb: ['Not-A-Service'] })), /isdb: Not-A-Service is not an internet service/);
    assert.throws(() => P(Object.assign({}, base, { health_check: 'HC-Nope' })), /health_check: HC-Nope is not a health check/);
    assert.throws(() => P(Object.assign({}, base, { sla_id: 9 })), /sla_id: health check HC-Internet has SLA target\(s\) 1, 2, not 9/);
    assert.throws(() => P(Object.assign({}, base, { isdb: undefined })), /match: name at least one application/);
    assert.throws(() => P(Object.assign({}, base, { dst: ['BRANCH-NET'] })), /dst: a rule matches either destination addresses or applications/);
    assert.throws(() => P(Object.assign({}, base, { mode: 'priority', sla_id: undefined, health_check: undefined })), /health_check: best quality compares/);
    assert.throws(() => P(Object.assign({}, base, { type: 'sdwan-drop-all' })), /type: one of/);
    assert.throws(() => P({ type: 'sdwan-rule-edit', rule_id: 99, mode: 'manual' }), /rule_id: rule 99 is not on this FortiGate/);
    assert.throws(() => P({ type: 'sdwan-rule-edit', rule_id: 1, links: ['wan1', 'wan2'] }), /nothing to change/);
    assert.throws(() => P({ type: 'sdwan-member-edit', interface: 'wan7', cost: 5 }), /interface: wan7 is not an SD-WAN member/);
    assert.throws(() => P({ type: 'sdwan-sla-edit', health_check: 'HC-Internet', sla_id: 1, jitter: 0 }), /jitter: a whole number 1 - 10000/);
    // create: an id, the fields this FortiOS spells, a move before a rule; the rollback deletes it
    const c = P(Object.assign({}, base, { before: 1 }));
    assert.deepEqual(c.calls.fortios.map((x) => x.method + ' ' + x.path), ['POST /api/v2/cmdb/system/sdwan/service', 'PUT /api/v2/cmdb/system/sdwan/service/6?action=move&before=1']);
    assert.deepEqual(c.calls.fortios[0].body, { id: 6, name: 'SaaS-primary', mode: 'sla', status: 'enable', src: [{ name: 'all' }], 'internet-service': 'enable', 'internet-service-app-ctrl': [], 'internet-service-app-ctrl-group': [], 'internet-service-name': [{ name: 'Microsoft-Office365' }],
      protocol: 0, 'start-port': 1, 'end-port': 65535, groups: [], 'priority-members': [{ 'seq-num': 1 }, { 'seq-num': 2 }], 'health-check': [{ name: 'HC-Internet' }], sla: [{ 'health-check': 'HC-Internet', id: 1 }], 'link-cost-factor': 'latency', 'hold-down-time': 0 });
    assert.ok(Object.keys(c.calls.fortios[0].body).every((f) => SW.WRITABLE.service.includes(f)), 'only allow-listed fields');
    assert.deepEqual(c.rollback.fortios.map((x) => x.method + ' ' + x.path), ['DELETE /api/v2/cmdb/system/sdwan/service/6']);
    // edit: only the changed fields, the rollback puts the previous values back
    const e = P({ type: 'sdwan-rule-edit', rule_id: 1, links: ['wan2', 'wan1'] });
    assert.deepEqual(e.calls.fortios, [{ method: 'PUT', path: '/api/v2/cmdb/system/sdwan/service/1', body: { 'priority-members': [{ 'seq-num': 2 }, { 'seq-num': 1 }] } }]);
    assert.deepEqual(e.rollback.fortios[0].body, { 'priority-members': [{ 'seq-num': 1 }, { 'seq-num': 2 }] });
    const mv = P({ type: 'sdwan-rule-move', rule_id: 3, where: 'before', target: 1 }); assert.match(mv.calls.fortios[0].path, /service\/3\?action=move&before=1$/); assert.match(mv.rollback.fortios[0].path, /service\/3\?action=move&before=4$/);
    const dl = P({ type: 'sdwan-rule-delete', rule_id: 2 }); assert.equal(dl.rollback.fortios[0].method, 'POST'); assert.deepEqual(dl.rollback.fortios[0].body['internet-service-name'], [{ name: 'Microsoft-Office365' }]); assert.match(dl.rollback.fortios[1].path, /service\/2\?action=move&before=3/, 'put back in its place');
    const sl = P({ type: 'sdwan-sla-edit', health_check: 'HC-Internet', sla_id: 1, jitter: 20 }); assert.equal(sl.calls.fortios[0].path, '/api/v2/cmdb/system/sdwan/health-check/HC-Internet');
    assert.deepEqual(sl.calls.fortios[0].body.sla[0], { id: 1, 'latency-threshold': 150, 'jitter-threshold': 20, 'packetloss-threshold': 1 }); assert.equal(sl.rollback.fortios[0].body.sla[0]['jitter-threshold'], 30);
    const me = P({ type: 'sdwan-member-edit', interface: 'lte1', cost: 50 }); assert.deepEqual(me.calls.fortios[0], { method: 'PUT', path: '/api/v2/cmdb/system/sdwan/members/3', body: { cost: 50 } }); assert.deepEqual(me.rollback.fortios[0].body, { cost: 100 });
    // FortiManager-managed: the device database, then the install
    const fm = SW.plan(doc, { type: 'sdwan-rule-status', rule_id: 4, status: 'disable' }, { via: 'fmg', device: 'FGT-BR-SYN', vdom: 'root' });
    assert.deepEqual(fm.calls.fmg, [{ method: 'update', url: '/pm/config/device/FGT-BR-SYN/vdom/root/system/sdwan/service/4', data: { status: 'disable' } }]); assert.match(fm.warnings[0], /SD-WAN template/);
    // FortiOS 6.4: health-check as a string; 6.2: ISDB by id on virtual-wan-link
    const d64 = Object.assign({}, doc, { config: SW.parseConfig({ sdwan: { results: FX.sdwan64() } }, { version: '6.4.12' }) });
    assert.equal(SW.plan(d64, Object.assign({}, base, { mode: 'priority', sla_id: undefined }), lan).calls.fortios[0].body['health-check'], 'HC-Internet');
    const d62 = Object.assign({}, doc, { config: SW.parseConfig({ sdwan: { results: FX.vwl62() } }, { version: '6.2.9', base: 'virtual-wan-link' }) });
    const c62 = SW.plan(d62, base, lan); assert.deepEqual(c62.calls.fortios[0].body['internet-service-id'], [{ id: 327782 }]); assert.match(c62.calls.fortios[0].path, /system\/virtual-wan-link\/service$/);
  } finally { s.done(); }
});

test('four-eyes, writing off, the approver runs it, read-back, the impact estimate (counts only), audit', async () => {
  const s = setup(); try {
    await readNow(s);
    const B = { device: ID, type: 'sdwan-rule-edit', rule_id: 1, links: ['wan2', 'wan1'], reason: 'wan1 jitter 45 ms in the steering map' };
    assert.equal((await s.call('POST', '/manage/plans', 'analyst', 'ana.syn', B)).status, 403, 'proposing: operators');
    assert.match((await s.call('POST', '/manage/plans', 'operator', 'omar.syn', Object.assign({}, B, { links: ['wan9'] }))).body.error, /links: wan9 is not an SD-WAN member/);
    assert.match((await s.call('POST', '/manage/plans', 'operator', 'omar.syn', Object.assign({}, B, { apps: ['x'] }))).body.error, /apps: a list of application ids/);
    assert.match((await s.call('POST', '/manage/plans', 'operator', 'omar.syn', Object.assign({}, B, { mode: 'all-the-links' }))).body.error, /mode must be one of/);
    const pr = await s.call('POST', '/manage/plans', 'operator', 'omar.syn', Object.assign({}, B, { evil: 1 })); assert.equal(pr.status, 200, JSON.stringify(pr.body));
    const id = pr.body.id; assert.equal(pr.body.evil, undefined); assert.equal(pr.body.status, 'proposed'); assert.equal(pr.body.shown, 'fortios');
    assert.deepEqual(pr.body.impact && [pr.body.impact.sessions, pr.body.impact.users, pr.body.impact.window], [380, 150, '24 h'], 'impact: counts');
    const iq = s.C.asked.find((q) => q.tag === 'sdw_impact'); assert.deepEqual(iq.p.ids.value, ['1']); assert.ok(!/omar|guest\.user/.test(JSON.stringify(pr.body.impact)));
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.plan.propose' && a.target === id));
    assert.equal((await s.call('GET', '/manage/plans?kind=sdwan', 'analyst', 'ana.syn')).body.plans.length, 1);
    assert.equal((await s.call('GET', '/manage/plans?kind=objects', 'analyst', 'ana.syn')).body.plans.length, 0);
    assert.equal((await s.call('POST', '/manage/plans/' + id + '/decide', 'admin', 'omar.syn', { decision: 'approved' })).status, 403, 'the proposer does not approve');
    assert.equal((await s.call('POST', '/manage/plans/' + id + '/decide', 'admin', 'ai:security-admin', { decision: 'approved' })).status, 403, 'an AI identity never approves');
    assert.equal((await s.call('POST', '/manage/plans/' + id + '/decide', 'operator', 'nora.syn', { decision: 'approved' })).status, 403, 'no approval scope');
    assert.equal((await s.call('POST', '/manage/plans/' + id + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' })).body.status, 'approved');
    assert.equal((await s.call('POST', '/manage/plans/' + id + '/run', 'operator', 'omar.syn', {})).status, 403, 'only the approver runs it');
    assert.match((await s.call('POST', '/manage/plans/' + id + '/run', 'admin', 'syed.syn', {})).body.error, /writing is switched off/);
    await s.call('PUT', '/manage/devices/' + ID + '/write', 'admin', 'syed.syn', { enabled: true, key: 'WriteKeySynthetic0123456789' });
    const rn = (await s.call('POST', '/manage/plans/' + id + '/run', 'admin', 'syed.syn', {})).body;
    assert.equal(rn.status, 'done', JSON.stringify(rn)); assert.match(rn.history.at(-1).what, /written and read back/);
    assert.deepEqual(s.fos.sd.service[0]['priority-members'], [{ 'seq-num': 2 }, { 'seq-num': 1 }]);
    const w = s.fos.calls.filter((c) => c.method !== 'GET'); assert.equal(w.length, 1); assert.equal(w[0].key, 'WriteKeySynthetic0123456789');
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.plan.run' && a.target === id));
    assert.equal(s.deps.state.collection('fgt_sdwan').get(ID).stale, true, 'the read is marked stale after a change');
    assert.ok(!s.logs.join(' ').includes('WriteKeySynthetic') && !s.logs.join(' ').includes('ReadKeySynthetic'), 'no key in a log line');
    // a create with a move, run end to end: the new rule lands before rule 1 and is read back in place
    await readNow(s);
    const c = (await s.call('POST', '/manage/plans', 'operator', 'omar.syn', { device: ID, type: 'sdwan-rule-create', name: 'Bulk-backup', mode: 'sla', links: ['wan2', 'wan1'], apps: [1003, 1004], health_check: 'HC-Internet', sla_id: 2, before: 1, reason: 'move bulk to the backup link (recommendation)' })).body;
    await s.call('POST', '/manage/plans/' + c.id + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' });
    const rc = (await s.call('POST', '/manage/plans/' + c.id + '/run', 'admin', 'syed.syn', {})).body; assert.equal(rc.status, 'done', JSON.stringify(rc.history));
    assert.deepEqual(s.fos.sd.service.map((x) => x.id), [6, 1, 2, 3, 4, 5]);
  } finally { s.done(); }
});

test('changed since proposed → refused (nothing written); a read-back that does not show the change → rolled back; an AI proposal is approved by another person', async () => {
  const s = setup({ ignore: true }); try {
    await readNow(s); await s.call('PUT', '/manage/devices/' + ID + '/write', 'admin', 'syed.syn', { enabled: true, key: 'WriteKeySynthetic0123456789' });
    const p1 = (await s.call('POST', '/manage/plans', 'operator', 'omar.syn', { device: ID, type: 'sdwan-rule-status', rule_id: 4, status: 'disable', reason: 'no traffic in 7 days' })).body;
    await s.call('POST', '/manage/plans/' + p1.id + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' });
    s.fos.sd.service[3]['priority-members'] = [{ 'seq-num': 1 }];   // edited on the FortiGate meanwhile
    const r1 = (await s.call('POST', '/manage/plans/' + p1.id + '/run', 'admin', 'syed.syn', {})).body;
    assert.equal(r1.status, 'failed'); assert.match(r1.history.at(-1).what, /changed since the plan - propose it again/); assert.equal(s.fos.calls.filter((c) => c.method !== 'GET').length, 0, 'nothing written');
    await readNow(s);
    const p2 = (await s.call('POST', '/manage/plans', 'operator', 'omar.syn', { device: ID, type: 'sdwan-member-edit', interface: 'lte1', cost: 50, reason: 'lte1 is the last resort link' })).body;
    await s.call('POST', '/manage/plans/' + p2.id + '/decide', 'admin', 'syed.syn', { decision: 'approved', comment: 'ok' });
    const r2 = (await s.call('POST', '/manage/plans/' + p2.id + '/run', 'admin', 'syed.syn', {})).body;
    assert.equal(r2.status, 'failed'); assert.equal(r2.rolled_back, true); assert.match(r2.history.at(-1).what, /rolled back/);
    assert.deepEqual(s.fos.calls.filter((c) => c.method === 'PUT').map((c) => c.body), [{ cost: 50 }, { cost: 100 }], 'the change and its rollback');
    // an AI proposal on someone's behalf: that person does not approve it
    const M = s.deps.fgtManage, p3 = await M.proposeWithImpact({ device: ID, type: 'sdwan-rule-status', rule_id: 3, status: 'disable', reason: 'shadowed by rule 1 (recommendation)', requested_by: 'omar.syn' }, 'ai:security-admin');
    assert.throws(() => M.decide(p3.id, 'approved', { user: 'omar.syn', role: 'admin' }), /the AI proposed this at your request/);
    assert.equal(M.decide(p3.id, 'approved', { user: 'syed.syn', role: 'admin' }).status, 'approved');
    // no SD-WAN read: a plan is refused until it is read
    const s2 = setup(); try { assert.match((await s2.call('POST', '/manage/plans', 'operator', 'omar.syn', { device: ID, type: 'sdwan-rule-status', rule_id: 3, status: 'disable', reason: 'shadowed by rule 1' })).body.error, /read its SD-WAN configuration first/); } finally { s2.done(); }
  } finally { s.done(); }
});

test('FortiOS 6.2 (virtual-wan-link) is read through the fallback path; a failed read says what to give the API profile', async () => {
  const s = setup({ v62: true }); try {
    const rd = await readNow(s); assert.equal(rd.status, 200, JSON.stringify(rd.body)); assert.equal(rd.body.base, 'virtual-wan-link'); assert.equal(rd.body.rules.length, 5);
    assert.ok(s.fos.calls.some((c) => c.path.startsWith('/api/v2/cmdb/system/virtual-wan-link')) && s.fos.calls.some((c) => c.path.startsWith('/api/v2/cmdb/firewall/internet-service')));
    assert.deepEqual(rd.body.rules[1].match.isdb, ['Microsoft-Office365'], 'ISDB ids resolved to names');
  } finally { s.done(); }
  const s2 = setup(); try {
    s2.deps.netopsInstance.inventory.credentials = () => ({ api: { token: 'WrongKeySynthetic0000000000', port: 8443 } });
    const r = await readNow(s2); assert.equal(r.status, 502); assert.match(r.body.error, /read-only REST API admin profile/);
    assert.equal((await s2.call('GET', '/sdwan/devices/' + ID, 'analyst', 'ana.syn')).body.read, false);
  } finally { s2.done(); }
});
