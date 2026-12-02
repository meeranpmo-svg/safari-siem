// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// FortiGate Administration - configuration revisions (engine/netops/fgt-config.js) over SYNTHETIC configurations: every secret
// removed before anything is stored (passwords, ENC values, private-key blocks, pre-shared keys, SNMP communities); a revision kept
// only when the configuration changed; "changed outside the platform" when no plan ran since; the diff and the sections it touches;
// roles on every route (the download for administrators only, audited); nothing invented when the answer is not a configuration.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const C = require('../engine/netops/fgt-config');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-12-02T09:00:00Z');
const CFG = (extra) => ['#config-version=FGT60F-7.2.10-FW-build1234:opmode=0', 'config system admin', '    edit "admin"', '        set password ENC SH2SyntheticPasswordHash==', '        set accprofile "super_admin"', '    next', 'end',
  'config vpn ipsec phase1-interface', '    edit "to-jed"', '        set psksecret ENC SyntheticPskValue', '        set remote-gw 203.0.113.10', '    next', 'end',
  'config vpn certificate local', '    edit "portal"', '        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----', 'MIISyntheticKeyMaterial', '-----END ENCRYPTED PRIVATE KEY-----"', '        set comments "web"', '    next', 'end',
  'config system snmp community', '    edit 1', '        set name "SyntheticCommunity"', '    next', 'end', 'config firewall address', '    edit "WEB-SRV"', '        set subnet 10.10.0.5 255.255.255.255', '    next'].concat(extra || []).concat(['end']).join('\n');
const SECRETS = ['SH2SyntheticPasswordHash', 'SyntheticPskValue', 'MIISyntheticKeyMaterial', 'SyntheticCommunity'];

test('scrub: every secret value removed - passwords, ENC values, a private-key block, pre-shared keys, the SNMP community', () => {
  const s = C.scrub(CFG());
  for (const x of SECRETS) assert.ok(!s.text.includes(x), x + ' removed');
  assert.ok(s.removed >= 4); assert.match(s.text, /set password <removed>/); assert.match(s.text, /set private-key <removed>/); assert.match(s.text, /set comments "web"/, 'the line after the key block is kept');
  assert.match(s.text, /set remote-gw 203\.0\.113\.10/); assert.match(s.text, /set subnet 10\.10\.0\.5/, 'everything else is kept');
});
test('diff: hunks with context, counts; too many differences → a summary', () => {
  const d = C.diff('a\nb\nc\nd\ne\nf\ng\nh\ni', 'a\nb\nC\nd\ne\nf\ng\nh\ni\nj');
  assert.equal(d.added, 2); assert.equal(d.removed, 1); assert.ok(d.hunks.length >= 1 && d.hunks[0].lines.includes('-c') && d.hunks[0].lines.includes('+C'));
  const big = C.diff(Array.from({ length: 50 }, (_, i) => 'x' + i).join('\n'), Array.from({ length: 50 }, (_, i) => 'y' + i).join('\n'), 20); assert.equal(big.too_large, true);
  assert.deepEqual(C.sections(CFG(), [28]), ['firewall address'], 'the section a changed line is in');
});

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fgtc-')), state = createState({ dir }), logs = [];
  let text = CFG(), plans = [];
  const fgtManage = { dev: (id) => { if (id !== 'lan:fortigate601' && id !== 'primaryfirewall') throw Object.assign(new Error('FortiGate not found'), { status: 404 }); return { id: 'lan:fortigate601', name: 'primaryfirewall', via: 'lan' }; },
    devices: () => [{ id: 'lan:fortigate601', name: 'primaryfirewall', via: 'lan' }], readText: async () => text, plansOf: () => plans };
  const log = { info: (m, x) => logs.push(JSON.stringify([m, x])), warn: (m, x) => logs.push(JSON.stringify([m, x])), error: (m, x) => logs.push(JSON.stringify([m, x])) };
  const deps = { state, config: { state_dir: dir }, log, now: () => NOW, fgtManage, noTimers: true };
  const api = fakeApi({ realRanks: true }); C.register(api, deps);
  const call = (m, u, role, user, b) => api.call(m, '/api/soc/netops/fortigate-admin/config' + u, { role, user, body: b });
  return { api, call, dir, logs, deps, set: (t) => { text = t; }, setPlans: (p) => { plans = p; }, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
test('routes: roles; a backup with the secrets removed; kept only when changed; changed outside the platform; diff; the download for administrators', async () => {
  const s = setup(); try {
    const id = 'lan:fortigate601';
    assert.equal((await s.call('GET', '/devices/' + id + '/revisions', 'viewer', 'vera.syn')).status, 403);
    assert.equal((await s.call('POST', '/devices/' + id + '/backup', 'analyst', 'ana.syn', {})).status, 403);
    const b1 = await s.call('POST', '/devices/' + id + '/backup', 'operator', 'omar.syn', {}); assert.equal(b1.status, 200, JSON.stringify(b1.body));
    assert.equal(b1.body.revision.n, 1); assert.equal(b1.body.revision.outside, false); assert.ok(b1.body.revision.removed_secrets >= 4);
    const f = fs.readFileSync(path.join(s.dir, 'fgt-config', 'lan_fortigate601', '1.conf'), 'utf8'); for (const x of SECRETS) assert.ok(!f.includes(x), 'not stored: ' + x);
    assert.equal((await s.call('POST', '/devices/' + id + '/backup', 'operator', 'omar.syn', {})).body.unchanged, true, 'the same configuration: no new revision');
    s.set(CFG(['    edit "NEW-NET"', '        set subnet 10.30.0.0 255.255.0.0', '    next']));
    const b2 = (await s.call('POST', '/devices/' + id + '/backup', 'operator', 'omar.syn', {})).body.revision;
    assert.equal(b2.n, 2); assert.equal(b2.outside, true, 'no plan ran since: changed outside the platform'); assert.deepEqual(b2.sections, ['firewall address']); assert.equal(b2.added, 3);
    s.setPlans([{ id: 'FGPL-000001', status: 'done', run_at: '2026-12-02T09:30:00Z' }]); s.deps.now = () => NOW + 3600000;
    s.set(CFG(['    edit "NEW-NET2"', '        set subnet 10.31.0.0 255.255.0.0', '    next']));
    const b3 = (await s.call('POST', '/devices/' + id + '/backup', 'operator', 'omar.syn', {})).body.revision; assert.equal(b3.outside, false, 'a plan ran since: not outside'); assert.deepEqual(b3.plans_since, ['FGPL-000001']);
    const ls = (await s.call('GET', '/devices/' + id + '/revisions', 'analyst', 'ana.syn')).body; assert.equal(ls.revisions.length, 3); assert.equal(ls.outside, 1);
    const df = (await s.call('GET', '/revisions/' + encodeURIComponent(id + ':3') + '/diff', 'analyst', 'ana.syn')).body; assert.equal(df.against.n, 2); assert.ok(df.hunks[0].lines.some((l) => l === '+    edit "NEW-NET2"'));
    assert.equal((await s.call('GET', '/revisions/' + encodeURIComponent(id + ':3') + '/diff?against=' + encodeURIComponent(id + ':1'), 'analyst', 'ana.syn')).body.against.n, 1);
    assert.equal((await s.call('GET', '/revisions/' + encodeURIComponent(id + ':3') + '/text', 'operator', 'omar.syn')).status, 403, 'the download: administrators');
    const tx = (await s.call('GET', '/revisions/' + encodeURIComponent(id + ':3') + '/text', 'admin', 'syed.syn')).body; assert.match(tx.text, /set password <removed>/); for (const x of SECRETS) assert.ok(!tx.text.includes(x));
    assert.ok(s.api.audits.some((a) => a.action === 'netops.fortigate.config.download') && s.api.audits.some((a) => a.action === 'netops.fortigate.config.backup'));
    assert.ok(!s.logs.join(' ').match(/Synthetic(Password|Psk|KeyMaterial|Community)/), 'no secret in a log line');
    assert.equal((await s.call('GET', '/revisions/nope:9/diff', 'analyst', 'ana.syn')).status, 404);
    s.set('<html>login page</html>'); assert.equal((await s.call('POST', '/devices/' + id + '/backup', 'operator', 'omar.syn', {})).status, 502, 'not a configuration: said, nothing stored');
  } finally { s.done(); }
});
