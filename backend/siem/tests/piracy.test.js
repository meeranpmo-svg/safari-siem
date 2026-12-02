// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Pirated / cracked software - the log evidence (engine/soc/piracy.js) over a stub ClickHouse answering by query tag, SYNTHETIC rows:
// the lists arrive validated (400 naming the field), every value is a parameter (never in the SQL), every query is time-bounded and
// LIMITed; process rows keep only listed names / hashes / markers and carry the slmgr /skms host; Software Protection 12288 with a
// KMS host, Office "unlicensed product", activation failures; EDR and Defender names; DNS list attribution; FortiGate downloads;
// analysts and above only (names in the answer), the read audited; memoised; no event store says so and invents nothing.
const test = require('node:test');
const assert = require('node:assert/strict');
const PI = require('../engine/soc/piracy');

const NOW = Date.UTC(2026, 11, 2, 9, 0);
const LISTS = { activators: ['KMSpico', 'KMS_VL_ALL'], processes: ['kmspico.exe', 'aact.exe'], cmdline: ['kms_vl_all', 'massgrave'], hashes: ['a'.repeat(64)], threats: ['autokms', 'keygen'],
  kms_domains: ['kms8.msguides.com'], warez_domains: ['thepiratebay.org'], web_categories: ['peer-to-peer file sharing', 'illegal or unethical'], download_markers: ['.torrent', 'keygen'] };
function harness(answers, extra) {
  const calls = [], routes = {}, audits = [];
  const ch = { query: async (sql, p, o) => { const tag = /^\/\*q:([a-z_0-9]+)\*\//.exec(sql)[1]; calls.push({ tag, sql, p, o }); return (answers[tag] || []).map((r) => Object.assign({}, r)); } };
  PI.register({ route: (m, p, fn) => { routes[m + ' ' + p] = fn; } }, Object.assign({ ch, now: () => NOW, config: {} }, extra || {}));
  const RANK = { viewer: 1, analyst: 2, operator: 3, admin: 4 };
  const call = async (body, role = 'analyst') => { let out = null;
    const ctx = { body, role, user: role + '.syn', ip: '10.0.0.5', path: '/x', ok: (b) => { out = { status: 200, body: b }; return out; }, fail: (s, m) => { out = { status: s, error: m }; return out; },
      need: (r) => { if ((RANK[role] || 0) < (RANK[r] || 0)) { out = { status: 403, error: 'requires role ' + r }; return false; } return true; }, audit: (a, t, d) => audits.push({ action: a, target: t, detail: d }) };
    await routes['POST /api/soc/piracy/evidence'](ctx); return out; };
  return { call, calls, audits };
}
const A = {
  pir_sources: [{ s: 'process_4688', n: 900, last_ts: '2026-12-02 08:00:00', hosts: 20, with_cmd: 0 }, { s: 'spp', n: 12, last_ts: '2026-12-02 07:00:00', hosts: 3, with_cmd: 0 }],
  pir_process: [
    { dev: 'WS-01', exe: 'kmspico.exe', ofn: 'kmspico.exe', h: '', cmd: '', who: ['omar.syn', 'ws-01$'], n: 3, last_ts: '2026-12-01 10:00:00', code: '1' },
    { dev: 'ws-02', exe: 'cscript.exe', ofn: 'cscript.exe', h: '', cmd: 'cscript //nologo C:\\Windows\\System32\\slmgr.vbs /skms kms8.msguides.com', who: ['lina.syn'], n: 1, last_ts: '2026-12-01 11:00:00', code: '4688' },
    { dev: 'ws-03', exe: 'renamed.exe', ofn: 'aact.exe', h: '', cmd: '', who: ['it.syn'], n: 1, last_ts: '2026-12-01 11:00:00', code: '1' },
    { dev: 'ws-04', exe: 'notepad.exe', ofn: 'notepad.exe', h: 'b'.repeat(64), cmd: 'notepad.exe', who: [], n: 9, last_ts: '2026-12-01 11:00:00', code: '1' },
  ],
  pir_spp: [
    { dev: 'ws-02', code: '12288', prov: 'Microsoft-Windows-Security-SPP', n: 2, last_ts: '2026-12-01 09:00:00', texts: ['The client has sent an activation request to the key management service machine. Info: 0x0, 0x0, kms.other.example:1688, 55c92734-d682-4d71-983e-d6ec3f16059f, 2026/12/1 9:00, 0, 2, 0'] },
    { dev: 'ws-05', code: '300', prov: 'Microsoft Office 16 Alerts', n: 1, last_ts: '2026-12-01 09:00:00', texts: ['UNLICENSED PRODUCT - Most features of Word have been disabled'] },
    { dev: 'ws-06', code: '8198', prov: 'Microsoft-Windows-Security-SPP', n: 4, last_ts: '2026-12-01 09:00:00', texts: ['License Activation (slui.exe) failed with the following error code: hr=0xC004F074'] },
  ],
  pir_edr: [{ dev: 'WS-01', threat: 'HackTool:Win32/AutoKMS', vendor: 'defender', cls: '', cat: 'Tool', proc: 'C:\\Users\\x\\kmspico.exe', h: '', rem: 'Quarantine', who: ['omar.syn'], n: 1, last_ts: '2026-12-01 10:05:00' }],
  pir_dns: [{ dev: '10.20.0.12', dk: 'ip', qn: 'kms8.msguides.com.', who: [''], n: 4, last_ts: '2026-12-01 10:00:00', blk: 0 }, { dev: 'ws-07', dk: 'host', qn: 'www.thepiratebay.org', who: ['zed.syn'], n: 2, last_ts: '2026-12-01 10:00:00', blk: 2 }],
  pir_web: [{ ip: '10.20.0.12', who: 'lina.syn', site: 'thepiratebay.org', cat: 'Peer-to-peer File Sharing', appname: '', u: 'thepiratebay.org/dl/x.torrent', n: 2, blk: 0, last_ts: '2026-12-01 10:00:00', dl: 1 }],
};

test('validation: each list entry is checked and the error names the field', async () => {
  const h = harness(A);
  let r = await h.call(Object.assign({}, LISTS, { kms_domains: ['not a domain'] })); assert.equal(r.status, 400); assert.match(r.error, /^kms_domains\[0\]/);
  r = await h.call(Object.assign({}, LISTS, { hashes: ['xyz'] })); assert.equal(r.status, 400); assert.match(r.error, /^hashes\[0\]/);
  r = await h.call(Object.assign({}, LISTS, { hours: 9999 })); assert.equal(r.status, 400); assert.match(r.error, /^hours/);
  r = await h.call(Object.assign({}, LISTS, { processes: 'kmspico.exe' })); assert.equal(r.status, 400); assert.match(r.error, /^processes/);
  r = await h.call(Object.assign({}, LISTS, { threats: ['bad\u0001'] })); assert.equal(r.status, 400);
  assert.equal(h.calls.length, 0, 'nothing queried for an invalid request');
});

test('roles: analysts and above only (the answer has user names); the read is audited', async () => {
  const h = harness(A);
  assert.equal((await h.call(LISTS, 'viewer')).status, 403);
  const r = await h.call(LISTS, 'analyst'); assert.equal(r.status, 200);
  assert.ok(h.audits.some((a) => a.action === 'piracy.evidence.read' && a.detail.process === 3 && a.detail.named === true));
});

test('evidence: listed names, original names, hashes and markers; KMS hosts; SPP kinds; EDR; DNS; downloads - parameters only', async () => {
  const h = harness(A), r = (await h.call(Object.assign({}, LISTS, { hashes: ['B'.repeat(64)] }))).body;
  assert.equal(r.configured, true); assert.equal(r.sources.process_4688.with_cmdline, 0);
  const p = Object.fromEntries(r.process.map((x) => [x.device, x]));
  assert.ok(p['ws-01'].name_listed && p['ws-01'].source === 'sysmon-1'); assert.deepEqual(p['ws-01'].users, ['omar.syn'], 'machine accounts are not people');
  assert.equal(p['ws-02'].cmdline_marker, 'slmgr /skms'); assert.deepEqual(p['ws-02'].kms_hosts, ['kms8.msguides.com']);
  assert.ok(p['ws-03'].name_listed, 'a renamed activator is caught by its original file name');
  assert.ok(p['ws-04'].hash_listed, 'a listed hash (case-insensitive)');
  const s = Object.fromEntries(r.spp.map((x) => [x.device, x]));
  assert.equal(s['ws-02'].kind, 'kms_request'); assert.deepEqual(s['ws-02'].kms_hosts, ['kms.other.example']);
  assert.equal(s['ws-05'].kind, 'not_genuine'); assert.equal(s['ws-06'].kind, 'activation_failed'); assert.equal(s['ws-06'].error, '0xc004f074');
  assert.equal(r.edr[0].device, 'ws-01'); assert.equal(r.edr[0].threat, 'HackTool:Win32/AutoKMS');
  const d = Object.fromEntries(r.dns.map((x) => [x.device, x]));
  assert.equal(d['10.20.0.12'].list, 'kms_domains'); assert.equal(d['10.20.0.12'].domain, 'kms8.msguides.com'); assert.equal(d['10.20.0.12'].device_kind, 'ip');
  assert.equal(d['ws-07'].list, 'warez_domains'); assert.equal(d['ws-07'].matched, 'thepiratebay.org');
  assert.equal(r.web[0].downloads, 1); assert.equal(r.web[0].device_kind, 'ip');
  for (const c of h.calls) {
    assert.match(c.sql, /^\/\*q:pir_/); assert.equal(c.o.readonly, true); assert.match(c.sql, /LIMIT \d+/, c.tag + ' is LIMITed');
    assert.ok(!/kmspico|msguides|thepiratebay|autokms|massgrave/i.test(c.sql), c.tag + ': no list value in the SQL');
    assert.ok(/fromUnixTimestamp64Milli\(\{(f|s7):Int64\}\)/.test(c.sql), c.tag + ' is bounded in time');
  }
  const pc = h.calls.find((c) => c.tag === 'pir_process'); assert.equal(pc.p.f.value, NOW - 168 * 3600000, 'the default window is 7 days');
  assert.ok(pc.p.hashes.value.includes('b'.repeat(64)), 'hashes lower-cased'); assert.match(pc.p.prx.value, /kmspico\\\.exe/, 'escaped into the pattern');
});

test('memoised per request; a never-matching pattern for an empty list; no event store says so', async () => {
  const h = harness(A); await h.call(LISTS); const n = h.calls.length; await h.call(LISTS); assert.equal(h.calls.length, n, 'the same request is answered from the memo');
  const h2 = harness({}); const r = (await h2.call({})).body; assert.equal(r.configured, false); assert.match(r.note, /enable/);
  assert.equal(h2.calls.find((c) => c.tag === 'pir_edr').p.trx.value, 'a^', 'an empty list matches nothing');
  const h3 = harness(A, { ch: null }); const r3 = (await h3.call(LISTS)).body; assert.equal(r3.configured, false); assert.equal(r3.process.length, 0); assert.match(r3.note, /not connected/);
});

test('kmsHosts and wordRx', () => {
  assert.deepEqual(PI.kmsHosts('Info: 0x0, kms01.corp.example:1688, x'), ['kms01.corp.example']);
  assert.deepEqual(PI.kmsHosts('cscript ospp.vbs /sethst:10.1.2.3'), ['10.1.2.3']);
  assert.deepEqual(PI.kmsHosts('nothing here'), []);
  const re = new RegExp(PI.wordRx(['crack']), 'i'); assert.ok(re.test('hacktool:win32/crack.a')); assert.ok(!re.test('hacktool:win32/crackmapexec'));
});
