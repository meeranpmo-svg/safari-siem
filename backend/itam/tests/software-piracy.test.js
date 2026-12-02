// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Pirated & unauthorised software (engine/software-piracy.js) over SYNTHETIC assets, a fake SIEM and fake Graph alerts:
// word-bounded name matching (legitimate names never match: Microsoft Office from Microsoft, "KMS Client Setup Keys", Codex CLI,
// Crackdown, the Deployment Toolkit), impersonation by publisher, activation against the organisation's own KMS host vs a foreign
// one, EDR / process / DNS / web evidence resolved to assets, the explainable score (EDR outweighs a name match, corroboration,
// recency, rarity), licence compliance kept apart, roles and the refused case, validation 400s naming the field, PDPL (names for
// operators only, the named read audited), marks (false positive / approved with a licence from the register), four-eyes
// proposals done by a person and verified by the next scan, the administrator's list edits, every state change audited.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');
const P = require('../engine/software-piracy');

const ADM = { user: 'syed.syn', role: 'admin' }, OP = { user: 'sam.syn', role: 'operator' }, OP2 = { user: 'nora.syn', role: 'operator' }, VW = { user: 'vera.syn', role: 'viewer' }, BOT = { user: 'ai:software', role: 'admin' };
const D = 86400000, NOW = Date.now();
const C = P.compile(P.effectiveLists({}));
const kinds = (name, publisher) => P.classifySoftware({ name, publisher }, C).map((x) => x.kind);

test('names: activators, cracks, release tags and impersonation match; legitimate names never do', () => {
  assert.deepEqual(kinds('KMSpico 10.2.0', ''), ['activator_installed']);
  assert.deepEqual(kinds('KMSAuto Net 2016', 'Ratiborus'), ['activator_installed']);
  assert.deepEqual(kinds('Microsoft Toolkit 2.6.4', ''), ['activator_installed']);
  assert.deepEqual(kinds('SynGame [FitGirl Repack]', ''), ['crack_installed', 'release_group']);
  assert.deepEqual(kinds('Adobe Photoshop CS6', 'Team Synthetic'), ['impersonation']);
  assert.deepEqual(kinds('Photoshop CS6 Portable', ''), ['impersonation_nopub']);
  assert.ok(kinds('AutoCAD 2024 keygen', '').includes('crack_installed'));
  for (const [n, p] of [['Microsoft Office Professional Plus 2019', 'Microsoft Corporation'], ['KMS Client Setup Keys', ''], ['Key Management Service host', 'Microsoft'], ['Codex CLI', 'OpenAI'],
    ['Crackdown 3', 'Microsoft Studios'], ['Microsoft Deployment Toolkit (6.3.8456.1000)', 'Microsoft'], ['Adobe Photoshop 2024', 'Adobe Inc.'], ['Nik Collection for Photoshop', 'DxO'], ['Patch My PC Publisher', 'Patch My PC'], ['WinRAR 6.02 (64-bit)', 'win.rar GmbH']])
    assert.deepEqual(kinds(n, p), [], n + ' must not match');
});

test('score: EDR outweighs a name match, corroboration, recency and rarity - every point has its reason', () => {
  const f = (id, kind, last) => ({ id, kind, family: P.W[kind][1], why: kind, last, status: 'open' });
  const edr = P.scoreDevice([f('a', 'edr', NOW)], NOW), name = P.scoreDevice([f('b', 'crack_installed', NOW)], NOW);
  assert.ok(edr.score > name.score, 'EDR 40 > name 20'); assert.equal(edr.score, 40); assert.equal(name.score, 20);
  const two = P.scoreDevice([f('a', 'edr', NOW), f('b', 'activator_installed', NOW)], NOW);
  assert.equal(two.score, Math.round((40 + 25) * 1.25)); assert.ok(two.reasons.some((r) => /corroborated by 2 independent sources/.test(r.why)));
  const old = P.scoreDevice([f('a', 'edr', NOW - 60 * D)], NOW); assert.equal(old.score, 20); assert.match(old.reasons[0].why, /last seen 60 days ago/);
  const rare = P.scoreDevice([f('b', 'crack_installed', NOW)], NOW, ['"X" is rare']); assert.equal(rare.score, 25); assert.ok(rare.reasons.some((r) => /rarity/.test(r.source)));
  assert.equal(two.reasons.reduce((n, r) => n + r.points, 0), two.score, 'the reasons add up to the score');
  const closed = P.scoreDevice([Object.assign(f('a', 'edr', NOW), { status: 'false_positive' })], NOW); assert.equal(closed.score, 0); assert.equal(closed.level, 'none');
  assert.equal(P.scoreDevice([f('a', 'edr', NOW), f('b', 'kms_foreign', NOW), f('c', 'dns_kms', NOW)], NOW).level, 'high');
});

function fakeSiem(state) {
  const calls = [];
  const fn = async (method, path, who, body) => {
    calls.push({ method, path, who, body });
    if (state.down) throw new Error('connect ECONNREFUSED (synthetic)');
    if (path === '/piracy/evidence') return { status: 200, json: state.evidence };
    if (path === '/m365/security') return { status: 200, json: state.m365 };
    return { status: 404, json: { error: 'no' } };
  };
  return { fn, calls };
}
const EVIDENCE = () => ({ at: new Date(NOW).toISOString(), window_h: 168, configured: true,
  sources: { process_4688: { events_7d: 900, hosts: 20, with_cmdline: 0 }, process_sysmon: { events_7d: 300, hosts: 3 }, spp: { events_7d: 12, hosts: 3 }, edr: { events_7d: 0 }, defender_local: { events_7d: 5, hosts: 2 }, dns: { events_7d: 5000, hosts: 30 }, web: { events_7d: 7000, hosts: 30 } },
  process: [
    { device: 'ws-01.corp.example', exe: 'kmspico.exe', original_name: 'kmspico.exe', hash: null, hash_listed: false, name_listed: true, cmdline_marker: null, kms_hosts: [], cmdline: '', users: ['omar.syn'], events: 3, last: NOW - D, source: 'sysmon-1' },
    { device: 'ws-02', exe: 'cscript.exe', name_listed: false, hash_listed: false, cmdline_marker: 'slmgr /skms', kms_hosts: ['kms8.msguides.com'], cmdline: 'cscript slmgr.vbs /skms kms8.msguides.com', users: ['lina.syn'], events: 1, last: NOW - 2 * D, source: '4688' },
    { device: 'ws-03', exe: 'cscript.exe', name_listed: false, hash_listed: false, cmdline_marker: 'slmgr /skms', kms_hosts: ['kms.corp.example'], cmdline: 'cscript slmgr.vbs /skms kms.corp.example', users: ['it.syn'], events: 1, last: NOW - D, source: '4688' },
    { device: 'lab-pc-99', exe: 'aact.exe', name_listed: true, hash_listed: false, cmdline_marker: null, kms_hosts: [], users: ['guest.syn'], events: 1, last: NOW - D, source: 'sysmon-1' },
  ],
  spp: [{ device: 'ws-03', code: '12288', provider: 'Microsoft-Windows-Security-SPP', kind: 'kms_request', kms_hosts: ['kms.corp.example'], events: 2, last: NOW - D },
    { device: 'ws-02', code: '12288', provider: 'Microsoft-Windows-Security-SPP', kind: 'kms_request', kms_hosts: ['kms.other.example'], events: 1, last: NOW - D }],
  edr: [{ device: 'ws-01', threat: 'HackTool:Win32/AutoKMS', vendor: 'defender', classification: 'Tool', process: 'C:\\Users\\x\\kmspico.exe', users: ['omar.syn'], events: 1, last: NOW - D }],
  dns: [{ device: '10.20.0.12', device_kind: 'ip', domain: 'kms8.msguides.com', list: 'kms_domains', matched: 'kms8.msguides.com', users: [], events: 4, blocked: 0, last: NOW - D }],
  web: [{ device: '10.20.0.12', site: 'thepiratebay.org', category: 'Peer-to-peer File Sharing', downloads: 1, url: 'thepiratebay.org/x.torrent', users: ['lina.syn'], events: 2, blocked: 0, last: NOW - D }],
  unavailable: [], errors: [] });
const M365 = { configured: true, alerts: { total: 2, list: [{ created: new Date(NOW - D).toISOString(), title: "'Keygen' hacktool was detected", severity: 'medium', status: 'new', user: 'omar.syn@corp.example', product: 'Microsoft Defender for Endpoint' },
  { created: new Date(NOW - D).toISOString(), title: "'AutoKMS' hacktool was detected", severity: 'low', status: 'new', user: 'zed.syn@corp.example' }] } };

async function setup(t, extra) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const st = { evidence: EVIDENCE(), m365: M365 }, S = fakeSiem(st);
  registerDuty(e.app.srv, e.app, Object.assign({ noTimer: true, python: process.env.PYTHON || 'python3', piracySiem: S.fn }, extra || {}));
  const call = (m, p, b, who) => e.req(m, p, Object.assign(b !== undefined ? { body: b } : {}, who));
  const A = e.app.store.collection('assets'), seen = new Date(NOW - 3600000).toISOString();
  A.put({ id: 'ws01', name: 'WS-01', type: 'workstation', status: 'in_use', custodian: 'omar.syn@corp.example', last_seen: seen, software: [{ name: 'KMSpico 10.2.0' }, { name: 'Microsoft Office Professional Plus 2019', publisher: 'Microsoft Corporation' }] });
  A.put({ id: 'ws02', name: 'WS-02', type: 'workstation', status: 'in_use', mgmt_ip: '10.20.0.12', last_seen: seen, software: [{ name: 'Adobe Photoshop CS6', publisher: 'Team Synthetic' }, { name: 'KMS Client Setup Keys' }] });
  A.put({ id: 'ws03', name: 'WS-03', type: 'workstation', status: 'in_use', last_seen: seen, software: [{ name: 'Microsoft Office Professional Plus 2019', publisher: 'Microsoft Corporation' }, { name: 'Microsoft Visio Professional', publisher: 'Microsoft' }] });
  for (let i = 4; i < 24; i++) A.put({ id: 'ws' + i, name: 'WS-' + i, type: 'workstation', status: 'in_use', last_seen: seen, software: [{ name: 'Google Chrome', publisher: 'Google' }] });
  e.app.store.collection('licences').put({ id: 'lic_ps', product: 'Adobe Photoshop', product_key_match: 'photoshop', seats: 5, cost: 5000, status: 'active' });
  e.app.store.collection('licences').put({ id: 'lic_office', product: 'Office 2019', product_key_match: 'office professional plus', seats: 1, cost: 400, status: 'active' });
  return { e, call, st, S };
}

test('the scan: evidence per source resolved to assets, the score with reasons, licensing apart, coverage', async (t) => {
  const { e, call, S } = await setup(t);
  const v = (await call('GET', '/software-piracy', undefined, OP)).json;
  const ws01 = v.devices.find((d) => d.key === 'ws01'), ws02 = v.devices.find((d) => d.key === 'ws02');
  assert.ok(ws01 && ws02, 'assets resolved by name (FQDN too) and by IP');
  assert.deepEqual(ws01.kinds.sort(), ['activator_installed', 'activator_process', 'defender_alert', 'edr'].sort());
  assert.equal(ws01.level, 'high'); assert.equal(ws01.score, 100);
  assert.ok(ws01.reasons.some((r) => /corroborated by 3 independent sources/.test(r.why)) && ws01.reasons.some((r) => /unusual for that type/.test(r.why) && /rarity/.test(r.source)), 'corroboration and rarity named');
  assert.ok(ws02.kinds.includes('impersonation') && ws02.kinds.includes('kms_foreign') && ws02.kinds.includes('dns_kms') && ws02.kinds.includes('torrent_download'));
  assert.ok(!v.findings.some((f) => /kms client setup keys/i.test(f.title)), 'documentation is not an indicator');
  assert.ok(!v.devices.find((d) => d.key === 'ws03'), 'the organisation\'s KMS host... not judged yet but not an indicator either');
  assert.ok(v.unverified_kms.some((x) => x.host === 'kms.other.example'), 'a private KMS host is not judged until the organisation\'s is set');
  assert.ok(v.devices.find((d) => d.key === 'host:lab-pc-99' && !d.in_register), 'a computer not in the register is still listed');
  assert.ok(v.licensing.unlicensed.some((x) => /Visio/.test(x.product)), 'unlicensed commercial software, from the studio');
  assert.ok(v.licensing.over.some((l) => l.id === 'lic_office' && l.over_by === 1) && v.kpis.cost_exposure === 400, 'over-deployed: true-up from the licence cost');
  assert.ok(!v.findings.some((f) => /Visio/.test(f.title)), 'unlicensed is not a piracy indicator');
  assert.equal(v.kpis.activators, 2); assert.equal(v.kpis.non_genuine, 1); assert.ok(v.kpis.devices >= 3);
  assert.equal(v.coverage.find((c) => c.key === 'process_4688').state, 'partial', '4688 without command lines says so');
  assert.equal(v.coverage.find((c) => c.key === 'edr').state, 'no data'); assert.equal(v.coverage.find((c) => c.key === 'org_kms').state, 'not set');
  assert.ok(v.unattributed.some((x) => x.user === 'zed.syn@corp.example'), 'a Defender alert for a person with no device stays unattributed');
  assert.ok(v.products.some((p) => p.title === 'kmspico.exe'), 'the per-product view');
  const ev = S.calls.find((c) => c.path === '/piracy/evidence');
  assert.equal(ev.who.role, 'analyst'); assert.equal(ev.who.user, 'system:software-piracy'); assert.ok(ev.body.processes.includes('kmspico.exe') && ev.body.kms_domains.includes('kms8.msguides.com'));
  assert.ok(e.app.store.auditTail(30).some((a) => a.action === 'software_piracy.read' && a.by === OP.user && a.detail.named === true), 'a read that shows names is audited');
  const dv = (await call('GET', '/software-piracy/devices/ws01', undefined, OP)).json;
  assert.ok(dv.by_source.inventory && dv.by_source.process && dv.by_source.edr && dv.by_source['defender-graph'], 'the drill-down groups evidence per source');
  assert.equal((await call('GET', '/software-piracy/devices/nope', undefined, OP)).status, 404);
  assert.equal((await call('GET', '/software-piracy/devices/' + encodeURIComponent('bad key!'), undefined, OP)).status, 400);
});

test('PDPL: viewers see counts, no names, no cost; refused actions', async (t) => {
  const { e, call } = await setup(t);
  const v = (await call('GET', '/software-piracy', undefined, VW)).json;
  assert.equal(v.named, false); assert.equal(v.kpis.cost_exposure, undefined);
  assert.ok(v.findings.every((f) => !('users' in f)) && v.findings.some((f) => f.users_count > 0), 'users removed, counted');
  assert.ok(v.devices.every((d) => !('custodian' in d))); assert.equal(v.unattributed.hidden, true);
  assert.ok(!JSON.stringify(v).includes('omar.syn'), 'no user name anywhere for a viewer');
  assert.ok(!e.app.store.auditTail(30).some((a) => a.action === 'software_piracy.read' && a.by === VW.user), 'no named read for the viewer');
  const fid = v.findings[0].id;
  assert.equal((await call('POST', '/software-piracy/findings/' + fid + '/mark', { status: 'false_positive', reason: 'synthetic reason' }, VW)).status, 403);
  assert.equal((await call('POST', '/software-piracy/proposals', { device_key: 'ws01', action: 'remove', finding_ids: [fid], reason: 'synthetic reason' }, VW)).status, 403);
  assert.equal((await call('POST', '/software-piracy/scan', {}, VW)).status, 403);
  assert.equal((await call('GET', '/software-piracy/lists', undefined, VW)).status, 403);
  assert.equal((await call('PUT', '/software-piracy/lists', { list: 'crack_markers', add: ['syncrack'], reason: 'synthetic' }, OP)).status, 403, 'operators cannot change the lists');
  assert.equal((await call('PUT', '/software-piracy/settings', { org_kms_hosts: ['kms.corp.example'] }, OP)).status, 403, 'settings are administrators\' only');
  assert.equal((await call('POST', '/software-piracy/ask', {}, VW)).status, 403);
});

test('organisation KMS host: its own is fine, any other is an indicator (settings validated, audited)', async (t) => {
  const { e, call } = await setup(t);
  let r = await call('PUT', '/software-piracy/settings', { org_kms_hosts: ['not a host!'] }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^org_kms_hosts\[0\]/);
  r = await call('PUT', '/software-piracy/settings', { window_days: 90 }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^window_days/);
  r = await call('PUT', '/software-piracy/settings', { org_kms_hosts: ['KMS.corp.example'], window_days: 14 }, ADM); assert.equal(r.status, 200); assert.deepEqual(r.json.org_kms_hosts, ['kms.corp.example']);
  const v = (await call('GET', '/software-piracy', undefined, OP)).json;
  assert.ok(!v.devices.find((d) => d.key === 'ws03'), 'activation against the organisation\'s own KMS host is not an indicator');
  assert.ok(v.findings.some((f) => f.device_key === 'ws02' && f.kind === 'kms_foreign' && f.title === 'kms.other.example'), 'any other KMS host is');
  assert.equal(v.coverage.find((c) => c.key === 'org_kms').state, 'set');
  assert.ok(e.app.store.auditTail(30).some((a) => a.action === 'software_piracy.settings' && a.by === ADM.user && a.detail.to.window_days === 14));
});

test('marks: false positive and approved with a licence from the register; validation names the field; audited', async (t) => {
  const { e, call } = await setup(t);
  let v = (await call('GET', '/software-piracy', undefined, OP)).json;
  const imp = v.findings.find((f) => f.kind === 'impersonation'), web = v.findings.find((f) => f.kind === 'torrent_download');
  let r = await call('POST', '/software-piracy/findings/' + imp.id + '/mark', { status: 'approved', reason: 'bought from a reseller (synthetic)' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^licence_id/);
  r = await call('POST', '/software-piracy/findings/' + imp.id + '/mark', { status: 'approved', reason: 'bought from a reseller (synthetic)', licence_id: 'lic_none' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /licence register/);
  r = await call('POST', '/software-piracy/findings/' + imp.id + '/mark', { status: 'false_positive' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^reason/);
  r = await call('POST', '/software-piracy/findings/' + imp.id + '/mark', { status: 'maybe', reason: 'xxxxx' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^status/);
  r = await call('POST', '/software-piracy/findings/PI-0000000000/mark', { status: 'false_positive', reason: 'synthetic reason' }, OP); assert.equal(r.status, 404);
  r = await call('POST', '/software-piracy/findings/' + imp.id + '/mark', { status: 'approved', reason: 'licensed through the reseller (synthetic)', licence_id: 'lic_ps' }, BOT); assert.equal(r.status, 403, 'a service identity cannot mark');
  r = await call('POST', '/software-piracy/findings/' + imp.id + '/mark', { status: 'approved', reason: 'licensed through the reseller (synthetic)', licence_id: 'lic_ps' }, OP); assert.equal(r.status, 200);
  r = await call('POST', '/software-piracy/findings/' + web.id + '/mark', { status: 'false_positive', reason: 'a Linux ISO torrent for the lab (synthetic)' }, OP2); assert.equal(r.status, 200);
  v = (await call('GET', '/software-piracy', undefined, OP)).json;
  const f = v.findings.find((x) => x.id === imp.id); assert.equal(f.status, 'approved'); assert.equal(f.mark.licence_id, 'lic_ps'); assert.equal(f.mark.licence, 'Adobe Photoshop');
  const ws02 = v.devices.find((d) => d.key === 'ws02'); assert.ok(!ws02.kinds.includes('impersonation') && !ws02.kinds.includes('torrent_download'), 'marked findings leave the score');
  assert.ok(e.app.store.auditTail(30).some((a) => a.action === 'software_piracy.mark' && a.by === OP.user && a.detail.to === 'approved' && a.detail.licence_id === 'lic_ps'));
  r = await call('POST', '/software-piracy/findings/' + imp.id + '/mark', { status: 'open' }, OP); assert.equal(r.status, 200);
  assert.equal((await call('GET', '/software-piracy', undefined, OP)).json.findings.find((x) => x.id === imp.id).status, 'open', 'reopened');
});

test('proposals: four-eyes, a person does it, the next scan verifies', async (t) => {
  const { e, call } = await setup(t);
  let v = (await call('GET', '/software-piracy', undefined, OP)).json;
  const kms = v.findings.find((f) => f.device_key === 'ws01' && f.kind === 'activator_installed'), other = v.findings.find((f) => f.device_key === 'ws02');
  let r = await call('POST', '/software-piracy/proposals', { device_key: 'ws01', action: 'wipe', finding_ids: [kms.id], reason: 'synthetic reason' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^action/);
  r = await call('POST', '/software-piracy/proposals', { device_key: 'ws01', action: 'remove', finding_ids: [other.id], reason: 'synthetic reason' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^finding_ids\[0\]/);
  r = await call('POST', '/software-piracy/proposals', { device_key: 'ws01', action: 'remove', finding_ids: [kms.id] }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^reason/);
  r = await call('POST', '/software-piracy/proposals', { device_key: 'ws01', action: 'remove', finding_ids: [kms.id], reason: 'KMSpico on a finance PC (synthetic)', approve: true }, BOT); assert.equal(r.status, 403, 'an AI identity cannot propose');
  r = await call('POST', '/software-piracy/proposals', { device_key: 'ws01', action: 'block_policy', finding_ids: [kms.id], reason: 'KMSpico on a finance PC (synthetic)', status: 'approved' }, OP); assert.equal(r.status, 200);
  const p = r.json; assert.equal(p.status, 'proposed', 'undeclared fields are dropped (no self-approval)'); assert.equal(p.proposed_by, OP.user);
  assert.equal((await call('POST', '/software-piracy/proposals', { device_key: 'ws01', action: 'block_policy', finding_ids: [kms.id], reason: 'again (synthetic)' }, OP2)).status, 409);
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/decide', { decision: 'approved' }, OP); assert.equal(r.status, 403, 'four-eyes: not the proposer');
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/decide', { decision: 'approved' }, BOT); assert.equal(r.status, 403, 'never an AI identity'); assert.match(r.json.error, /person/);
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/done', { note: 'removed in Endpoint Central (synthetic)' }, OP); assert.equal(r.status, 409, 'not before an approval');
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/decide', { decision: 'rejected' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^comment/);
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/decide', { decision: 'approved', comment: 'go ahead' }, ADM); assert.equal(r.status, 200); assert.equal(r.json.decided_by, ADM.user);
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/decide', { decision: 'approved' }, ADM); assert.equal(r.status, 409, 'decided once');
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/done', { note: 'ok' }, OP); assert.equal(r.status, 400); assert.match(r.json.error, /^note/);
  r = await call('POST', '/software-piracy/proposals/' + p.id + '/done', { note: 'uninstalled through Endpoint Central (synthetic)' }, OP); assert.equal(r.status, 200); assert.equal(r.json.status, 'done');
  assert.ok(e.app.store.collection('software_policy').all().some((x) => x.id === '|kmspico' && x.status === 'blocked' && x.by === OP.user), 'the block-policy entry is written by the person who did it');
  // the agent reports again with KMSpico gone: the next scan verifies the work
  const A = e.app.store.collection('assets'), a = A.get('ws01'); a.software = a.software.filter((x) => !/kmspico/i.test(x.name)); a.last_seen = new Date(Date.now() + 1000).toISOString(); A.put(a);
  v = (await call('POST', '/software-piracy/scan', {}, OP)).json;
  assert.equal(v.proposals.find((x) => x.id === p.id).status, 'verified');
  // another: done, but the agent still reports the product after the work - not verified
  const imp = v.findings.find((f) => f.device_key === 'ws02' && f.kind === 'impersonation');
  const p2 = (await call('POST', '/software-piracy/proposals', { device_key: 'ws02', action: 'remove', finding_ids: [imp.id], reason: 'Photoshop from an unknown publisher (synthetic)' }, OP2)).json;
  assert.equal((await call('POST', '/software-piracy/proposals/' + p2.id + '/decide', { decision: 'approved' }, OP)).status, 403, 'an operator without the approver scope cannot approve');
  assert.equal((await call('POST', '/software-piracy/proposals/' + p2.id + '/decide', { decision: 'approved' }, ADM)).status, 200);
  assert.equal((await call('POST', '/software-piracy/proposals/' + p2.id + '/done', { note: 'removed by hand (synthetic)' }, OP2)).status, 200);
  const b = A.get('ws02'); b.last_seen = new Date(Date.now() + 5000).toISOString(); A.put(b);
  v = (await call('POST', '/software-piracy/scan', {}, OP)).json;
  const q = v.proposals.find((x) => x.id === p2.id); assert.equal(q.status, 'not_verified'); assert.match(q.verify_detail, /Photoshop/);
  const acts = e.app.store.auditTail(80).map((x) => x.action);
  for (const x of ['software_piracy.propose', 'software_piracy.decide', 'software_piracy.done', 'software_piracy.verify', 'software_piracy.scan']) assert.ok(acts.includes(x), x + ' audited');
});

test('the administrator extends and trims the lists (validated, audited); the scan follows', async (t) => {
  const { e, call } = await setup(t);
  e.app.store.collection('assets').put({ id: 'ws90', name: 'WS-90', type: 'workstation', status: 'in_use', software: [{ name: 'SynUnlockPro 3', publisher: 'Nobody' }] });
  let r = await call('PUT', '/software-piracy/lists', { list: 'nope', add: ['x'], reason: 'synthetic' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^list/);
  r = await call('PUT', '/software-piracy/lists', { list: 'kms_domains', add: ['not a domain'], reason: 'synthetic change' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^add\[0\]/);
  r = await call('PUT', '/software-piracy/lists', { list: 'hashes', add: ['xyz'], reason: 'synthetic change' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /hash/);
  r = await call('PUT', '/software-piracy/lists', { list: 'crack_markers', add: [], reason: 'synthetic change' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^add/);
  r = await call('PUT', '/software-piracy/lists', { list: 'crack_markers', add: ['synunlockpro'] }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^reason/);
  r = await call('PUT', '/software-piracy/lists', { list: 'impersonation', rules: [{ product: 'SynCAD', starts: ['syncad'] }], reason: 'synthetic change' }, ADM); assert.equal(r.status, 400); assert.match(r.json.error, /^publishers/);
  r = await call('PUT', '/software-piracy/lists', { list: 'crack_markers', add: ['SynUnlockPro'], remove: ['repack'], reason: 'seen at the customer (synthetic)' }, ADM); assert.equal(r.status, 200);
  assert.ok(r.json.lists.crack_markers.includes('SynUnlockPro') && !r.json.lists.crack_markers.includes('repack'));
  r = await call('PUT', '/software-piracy/lists', { list: 'impersonation', rules: [{ product: 'SynCAD', starts: ['syncad'], publishers: ['synsoft'] }], reason: 'a CAD product we license (synthetic)' }, ADM); assert.equal(r.status, 200);
  assert.ok(r.json.lists.impersonation.some((x) => x.product === 'SynCAD'));
  const v = (await call('GET', '/software-piracy', undefined, OP)).json;
  assert.ok(v.findings.some((f) => f.device_key === 'ws90' && f.kind === 'crack_installed'), 'the added term is used by the next scan');
  const ls = (await call('GET', '/software-piracy/lists', undefined, OP)).json; assert.ok(ls.changes.some((c) => c.list === 'crack_markers' && c.remove.includes('repack')));
  assert.ok(e.app.store.auditTail(30).some((a) => a.action === 'software_piracy.lists' && a.target === 'crack_markers' && a.detail.added.includes('SynUnlockPro') && a.detail.removed.includes('repack')));
});

test('the SIEM down: the installed-software scan still answers and the coverage says why', async (t) => {
  const { call, st } = await setup(t); st.down = true;
  const v = (await call('GET', '/software-piracy', undefined, OP)).json;
  assert.equal(v.siem.ok, false); assert.match(v.siem.error, /not reachable/);
  assert.ok(v.findings.some((f) => f.kind === 'activator_installed'), 'inventory findings still there');
  assert.ok(!v.findings.some((f) => f.family === 'process'), 'nothing invented for the log sources');
  assert.equal(v.coverage.find((c) => c.key === 'dns').state, 'not connected');
});
