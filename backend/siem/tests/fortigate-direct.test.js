// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration as the ONE place for every firewall WITHOUT FortiManager (from the field: "we don't have a FortiManager",
// "we have to add all the firewalls and manage and maintain from one place"), over SYNTHETIC FortiGates: two standalone FortiGates
// read directly with their own key (one healthy, one whose certificate no longer matches the pin) and one LAN FortiGate read by the
// network poller. Covered:
//   - the brand helper: a page switched off maps to the page that does its job (built in fortigate-fleet → fortigate-admin, the
//     brand's own pages_alt), an alternative that is itself off is never used; the page copy (zyb-org template) has the same default
//   - no link field the engines produce points to fortigate-fleet when it is off (estate plans and suggestions)
//   - the fleet overview from directly-added FortiGates with no FortiManager: no 503, no "FortiManager not connected", per FortiGate
//     up / down, CPU, memory, sessions, FortiOS against the target, licences, HA, tunnels, SD-WAN, the last backup, open plans and
//     the read's state (certificate → re-pin), worst first
//   - the firmware target per model without FortiManager (admin only, validated, audited) - it drives the overview, FortiManager's
//     assessment of the standalone FortiGates and a firmware plan for a LAN FortiGate (other change types refused for it)
//   - bulk add: validated (400 naming the line and field, no credential accepted), admin only (operator refused), audited, and the
//     onboarding assistant started for each
//   - the AI Security Administrator's prompt names no FortiManager when there is none
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const BR = require('../engine/util/brand');
const E = require('../engine/netops/estate');
const X = require('../engine/netops/fgt-admin');
const NO = require('../engine/netops/net-onboard');
const routes = require('../engine/netops/routes');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-12-03T08:00:00Z'), FPX = Array.from({ length: 32 }, () => 'AB').join(':'), sec = (d) => Math.floor((NOW + d * 86400000) / 1000);

test('brand helper: an off page maps to the page doing its job; the built-in default matches the page copy; no loop, no off alternative', () => {
  const safari = { pages_off: ['fortigate-fleet', 'wireless'], pages_alt: { wireless: 'h3c-wireless' } };
  assert.equal(BR.pageFor('fortigate-fleet.html', safari), 'fortigate-admin.html', 'built in: no FortiManager → FortiGate Administration');
  assert.equal(BR.pageFor('fortigate-fleet.html#FGT-HQ?x', safari), 'fortigate-admin.html#FGT-HQ?x', 'the anchor stays');
  assert.equal(BR.pageFor('wireless.html', safari), 'h3c-wireless.html', 'the brand\'s own alternative');
  assert.equal(BR.pageFor('/dashboards/wireless.html', safari), '/dashboards/h3c-wireless.html');
  assert.equal(BR.pageFor('wireless.html', { pages_off: [] }), 'wireless.html', 'another customer (Aruba) keeps wireless.html');
  assert.equal(BR.pageFor('fortigate-fleet.html', { pages_off: [] }), 'fortigate-fleet.html', 'with FortiManager the fleet page stays');
  assert.equal(BR.pageFor('fortigate-fleet.html', { pages_off: ['fortigate-fleet', 'fortigate-admin'] }), 'fortigate-fleet.html', 'an alternative that is off is not used');
  assert.equal(BR.pageFor('a.html', { pages_off: ['a', 'b'], pages_alt: { a: 'b', b: 'a' } }), 'a.html', 'a loop ends unchanged');
  assert.equal(BR.pageFor('soc-lr.html', safari), 'soc-lr.html', 'an off page without an alternative is left for the menus to hide');
  // the page copy's built-in default is the same map (tools/brand/zyb-org.template.js)
  const tpl = fs.readFileSync(path.join(__dirname, '../../../tools/brand/zyb-org.template.js'), 'utf8'), m = /var ALT = (\{[^}]*\})/.exec(tpl);
  assert.ok(m, 'the template carries zybPageFor'); assert.deepEqual(Function('return ' + m[1])(), Object.assign({}, BR.ALT_BUILT_IN));
  // the brand setting: pages_alt is checked (ids only)
  const ok = BR.check(Object.assign({}, require('../engine/util/brand.default.json'), { pages_alt: { wireless: 'h3c-wireless', bad: '../x', same: 'same' } }), 'synthetic');
  assert.deepEqual(ok.pages_alt, { wireless: 'h3c-wireless' }, 'only id → another id is kept');
});

test('estate: plan and suggestion links go to FortiGate Administration when the fleet page is off', () => {
  const day = (d) => new Date(NOW + d * 86400000).toISOString().slice(0, 10);
  const devs = [{ name: 'FGT-SYN-1', serial: 'FG1', site: 'HQ', model: 'FortiGate-60F', firmware: '7.0.12', health: 'ok', conn: 'up', conf: 'not managed', ha_mode: 'standalone', ha_members: [], links: [], findings: [{ code: 'firmware', severity: 'medium' }], z: {}, licences: [{ name: 'forticare', expires: day(100) }] }];
  const fmg = { status: () => ({ configured: true }), changes: () => [{ id: 'FGCH-000001', type: 'firmware-upgrade', status: 'proposed', version: '7.2.10', devices: ['FGT-SYN-1'] }],
    fleet: () => ({ status: {}, kpis: { tunnels: { up: 0, down: 0 } }, changes_open: 1, devices: devs, models: [{ model: 'FortiGate-60F', devices: 1, target: '7.2.10', versions: { '7.0.12': 1 } }] }) };
  const off = { pages_off: ['fortigate-fleet'] }, on = { pages_off: [] };
  const v = E.createEstate({ fmgApi: fmg, now: () => NOW, pageFor: (h) => BR.pageFor(h, off) }).build();
  const links = JSON.stringify(v);
  assert.ok(!/fortigate-fleet\.html/.test(links), 'no link field to the switched-off fleet page');
  assert.ok(v.firmware.plans.length && v.firmware.plans.every((p) => p.page === 'fortigate-admin.html'));
  const s = v.suggestions.find((x) => x.kind === 'firmware'); assert.equal(s.where, 'fortigate-admin.html'); assert.match(s.note, /FortiGate Administration/);
  const w = E.createEstate({ fmgApi: fmg, now: () => NOW, pageFor: (h) => BR.pageFor(h, on) }).build();
  assert.equal(w.suggestions.find((x) => x.kind === 'firmware').where, 'fortigate-fleet.html', 'with FortiManager: the fleet page');
});

const { setup } = require('./fgt-direct-fixtures');

test('fleet overview without FortiManager: every directly-added FortiGate, worst first, no FortiManager needed or named', async () => {
  const t = await setup();
  try {
    assert.equal(t.deps.fmgApi.status().fortimanager, false, 'no FortiManager in this world');
    const r = await t.api.call('GET', '/api/soc/netops/fortigate-admin', { role: 'viewer', user: 'v.syn' });
    assert.equal(r.status, 200, JSON.stringify(r.body)); const O = r.body.overview;
    assert.deepEqual(O.rows.map((x) => x.name).sort(), ['FGT-BR-SYN', 'FGT-HQ-SYN', 'FGT-LAN-SYN']);
    assert.equal(O.rows[0].name, 'FGT-BR-SYN', 'worst first: the one the platform cannot read');
    const br = O.rows[0]; assert.equal(br.up, false); assert.equal(br.api.state, 'cert'); assert.match(br.api.text, /re-pin/);
    const hq = O.rows.find((x) => x.name === 'FGT-HQ-SYN');
    assert.deepEqual([hq.via, hq.up, hq.cpu, hq.mem, hq.sessions, hq.firmware, hq.firmware_state], ['direct', true, 22, 47, 15000, '7.2.8', 'no target']);
    assert.deepEqual(hq.tunnels, { up: 1, down: 1 }); assert.deepEqual(hq.sdwan, { members: 2, down: 1, out_of_sla: 0 });
    assert.equal(hq.licences.next.days, 12); assert.equal(hq.licences.due30, 1); assert.equal(hq.ha.mode, 'standalone'); assert.equal(hq.backup, null); assert.equal(hq.api.state, 'ok');
    const lan = O.rows.find((x) => x.name === 'FGT-LAN-SYN'); assert.deepEqual([lan.via, lan.up, lan.cpu, lan.firmware], ['lan', true, 35, '7.2.6']);
    assert.equal(O.kpis.devices, 3); assert.equal(O.kpis.down, 1); assert.equal(O.kpis.repin, 1); assert.equal(O.kpis.no_backup, 3);
    assert.ok(!/FortiManager (is )?not (connected|set up)/i.test(JSON.stringify(r.body)), 'nothing says FortiManager is missing');
    assert.ok(r.body.insights.some((i) => /standalone FortiGate\(s\) not answering/.test(i.text)) && !r.body.insights.some((i) => /not connected to FortiManager/.test(i.text)));
    // the per-FortiGate pages answer for the direct ones too (none is a 503)
    for (const n of ['FGT-HQ-SYN', 'FGT-LAN-SYN']) assert.equal((await t.api.call('GET', '/api/soc/netops/fortigate-admin/devices/' + n, { role: 'analyst', user: 'a.syn' })).status, 200, n);
    // the overview, pure: sorting and the "nothing guessed" rule
    const pure = X.overview([{ id: 'a', name: 'A', conn: 'up', model: 'M', firmware: '7.2.1', metrics: null, licences: [], tunnels: [], links: [] }], { targets: { M: '7.2.2' }, now: NOW }).rows[0];
    assert.deepEqual([pure.cpu, pure.sdwan, pure.licences.next, pure.firmware_state], [null, null, null, 'behind']);
  } finally { t.done(); }
});

test('firmware target per model without FortiManager: admin only, validated, audited; drives the overview, the assessment and a LAN firmware plan', async () => {
  const t = await setup();
  try {
    const PUT = (who, b) => t.api.call('PUT', '/api/soc/netops/fortigate-admin/firmware-targets', { role: who, user: who + '.syn', body: b });
    assert.equal((await PUT('operator', { targets: ['FortiGate-60F=7.2.10'] })).status, 403, 'operators do not set targets');
    for (const [b, re] of [[{}, /targets is required/], [{ targets: ['FortiGate-60F'] }, /targets\[0\]/], [{ targets: ['FortiGate-60F=7.2.10', 'fortigate 60f=7.2.11'] }, /targets\[1\].*twice/], [{ targets: 'x' }, /targets must be a list/]]) {
      const r = await PUT('admin', b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
    }
    const ok = await PUT('admin', { targets: ['FortiGate-60F=7.2.10', 'FortiGate 100F=7.2.10'] });
    assert.equal(ok.status, 200, JSON.stringify(ok.body)); assert.deepEqual(JSON.parse(fs.readFileSync(t.cfgFile, 'utf8')).fortimanager.firmware_targets, ['FortiGate-60F=7.2.10', 'FortiGate 100F=7.2.10'], 'stored');
    const a = t.api.audits.find((x) => x.action === 'netops.fortigate_admin.firmware_targets'); assert.ok(a && a.user === 'admin.syn' && a.detail.targets.length === 2, 'audited with who and what');
    const O = (await t.api.call('GET', '/api/soc/netops/fortigate-admin', { role: 'viewer', user: 'v.syn' })).body;
    assert.equal(O.overview.rows.find((x) => x.name === 'FGT-HQ-SYN').firmware_state, 'behind', 'standalone: 7.2.8 behind 7.2.10');
    assert.equal(O.overview.rows.find((x) => x.name === 'FGT-LAN-SYN').firmware_state, 'behind', 'LAN: "FortiGate 100F" matched, 7.2.6 behind');
    assert.ok(O.devices.find((d) => d.name === 'FGT-LAN-SYN').next.some((n) => n.type === 'firmware-upgrade'), 'the LAN FortiGate\'s next step: a firmware plan');
    assert.ok(t.deps.fmgApi.device('FGT-HQ-SYN').findings.some((f) => f.code === 'firmware' && /the target/.test(f.title)), 'the standalone assessment uses the same target');
    assert.equal(O.fleet_models.find((m) => m.model === 'FortiGate 100F').target, '7.2.10');
    // a firmware plan for the LAN FortiGate: four-eyes like the others; any other change type is refused for it
    const P = (b) => t.api.call('POST', '/api/soc/fortimanager/changes', { role: 'operator', user: 'op.syn', body: b });
    const plan = await P({ type: 'firmware-upgrade', devices: ['FGT-LAN-SYN'], version: '7.2.10', window: '2026-12-10T02:00', reason: 'FortiOS behind the target (synthetic)' });
    assert.equal(plan.status, 200, JSON.stringify(plan.body)); assert.deepEqual(plan.body.from, ['7.2.6']);
    const bad = await P({ type: 'retrieve-config', devices: ['FGT-LAN-SYN'], reason: 'synthetic reason, long enough' });
    assert.equal(bad.status, 400); assert.match(bad.body.error, /only a firmware plan/);
    assert.equal((await t.api.call('POST', '/api/soc/fortimanager/changes/' + plan.body.id + '/decide', { role: 'admin', user: 'op.syn', body: { decision: 'approved' } })).status, 403, 'the proposer does not approve');
    const ov = (await t.api.call('GET', '/api/soc/netops/fortigate-admin', { role: 'viewer' })).body.overview.rows.find((x) => x.name === 'FGT-LAN-SYN');
    assert.equal(ov.plans_open.length, 1, 'the open plan shows on its overview row');
  } finally { t.done(); }
});

test('bulk add: validated (the line and field named, no credential), admin only, audited; the assistant started for each', async () => {
  const t = await setup();
  try {
    const B = (who, b) => t.api.call('POST', '/api/soc/netops/fortigate-admin/bulk-add', { role: who, user: who + '.syn', body: b });
    const two = { devices: [{ name: 'FGT-SITE-A', ip: '10.30.0.1', site: 'Site A (synthetic)' }, { name: 'FGT-SITE-B', ip: '10.31.0.1' }] };
    assert.equal((await B('operator', two)).status, 403, 'operators do not add firewalls');
    for (const [b, re] of [
      [{}, /devices is required/], [{ devices: [] }, /devices needs at least one entry/],
      [{ devices: [{ name: 'FGT-X', ip: '10.30.0.9', api_key: 'abc' }] }, /devices\[0\]\.api_key: no credentials/],
      [{ devices: [{ name: 'FGT-X', ip: '10.30.0.9', password: 'abc' }] }, /devices\[0\]\.password: no credentials/],
      [{ devices: [{ name: 'FGT-X', ip: '10.30.0.9', colour: 'red' }] }, /devices\[0\]\.colour is not a field/],
      [{ devices: [{ name: 'FGT-OK', ip: '10.30.0.8' }, { name: 'FGT-Y', ip: 'not-an-ip' }] }, /devices\[1\]\.ip/],
      [{ devices: [{ name: 'FGT-Z', ip: '10.0.200.1' }] }, /devices\[0\]\.ip: 10\.0\.200\.1 is already used by FGT-LAN-SYN/],
      [{ devices: [{ name: 'FGT-P', ip: '203.0.113.5' }] }, /devices\[0\]\.confirm_public/],
      [{ devices: [{ name: 'FGT-D1', ip: '10.30.0.7' }, { name: 'FGT-D2', ip: '10.30.0.7' }] }, /devices\[1\]\.ip: 10\.30\.0\.7 is listed twice/]]) {
      const r = await B('admin', b); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
    }
    assert.equal(t.N.inventory.list().length, 1, 'nothing added while any line is wrong');
    const r = await B('admin', two); assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body.added.map((x) => [x.name, x.ip]), [['FGT-SITE-A', '10.30.0.1'], ['FGT-SITE-B', '10.31.0.1']]);
    assert.match(r.body.added[0].link, /^connections\.html\?onboard=fgt-site-a&step=reach#netonboard$/);
    for (const x of r.body.added) { const d = (await t.api.call('GET', '/api/soc/netops/net-onboard/devices/' + x.id, { role: 'viewer' })).body;
      assert.equal(d.type, 'fortigate'); assert.equal(d.steps.find((s) => s.key === 'identity').state, 'pass', 'the assistant started: identity checked'); }
    assert.equal(t.N.inventory.get('fgt-site-a').vendor, 'fortigate'); assert.equal(t.N.inventory.get('fgt-site-a').site, 'Site A (synthetic)');
    const a = t.api.audits.find((x) => x.action === 'netops.fortigate_admin.bulk_add'); assert.ok(a && a.user === 'admin.syn' && a.detail.count === 2);
    assert.ok(!JSON.stringify(t.api.audits).match(/api_key|password|token/i), 'no credential in the audit');
  } finally { t.done(); }
});

test('AI Security Administrator without FortiManager: the prompt says the FortiGates are read directly and never sends a person to FortiManager', async () => {
  const t = await setup();
  try {
    const prompts = [];
    class Fake { constructor() { this.messages = { create: async (p) => { prompts.push(p); return { stop_reason: 'end_turn', content: [{ type: 'text', text: 'ok (synthetic)' }], usage: {} }; } }; } }
    const A = X.createFgtAdmin({ fmg: () => t.deps.fmgApi, fwAudit: () => null, netops: () => t.N, config: Object.assign({ ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } }, { netops: { ai: {} }, secrets: { netops: { anthropic_api_key: 'sk-ant-synthetic' } } }), sdk: Fake, now: () => NOW });
    await A.ask({ question: 'Which FortiGates need attention?' }, { user: 'op.syn', role: 'operator' });
    assert.match(prompts[0].system, /NO FortiManager here/); assert.match(prompts[0].system, /Never tell anyone to use FortiManager/);
    assert.doesNotMatch(prompts[0].system, /managed through FortiManager/);
    const v = A.view(); assert.ok(v.overview.rows.length === 3);
  } finally { t.done(); }
});
