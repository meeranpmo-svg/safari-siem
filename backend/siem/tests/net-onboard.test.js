// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Network device onboarding assistant (engine/netops/net-onboard.js) and the two field fixes it ships with, over SIMULATED devices
// (synthetic Comware / WX outputs behind the cli-helper.py request shape, a fake poller for the FortiGate, injected TCP probes):
//   Fix 1 - a helper ended by SIGTERM (the service stopping / restarting) is kind 'interrupted' (cli.js realRunner), never stored as the
//           device's error (H3C switch, WX controller, rogue sync), the last good data is kept, the shutdown hook marks running reads,
//           and the catch-up about 2 minutes after the start reads the device again (injected scheduler)
//   Fix 2 - the H3C switch read: essentials first, a session budget for its fixed command count, partial results kept with stale views
//           and per-command timings; the Integration Hub's Test is display version only
//   the assistant - identity validation (400s naming the field), reachability mapped to its fix (timed out / refused / unreachable,
//           the platform server's IP named), the login test failures mapped, host-key trust admin only, progress stored and audited,
//           roles (viewer / operator / admin and the refused cases), Sync now fanning out per type one session at a time, the
//           troubleshooter rules, the counts-only summary for Operations Command.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createState } = require('../engine/soc/state');
const routes = require('../engine/netops/routes');
const H3C = require('../engine/netops/h3c');
const W = require('../engine/netops/h3c-wlan');
const PF = require('../engine/netops/patch-feed');
const NO = require('../engine/netops/net-onboard');
const CLI = require('../engine/netops/cli');
const { fakeApi } = require('./soc-fakes');
const { fakeWx } = require('./h3c-wlan-fixtures');

const BRIEF = `Brief information on interfaces in bridge mode:
Link: ADM - administratively down; Stby - standby
Speed: (a) - auto
Duplex: (a)/A - auto; H - half; F - full
Type: A - access; T - trunk; H - hybrid
Interface            Link Speed   Duplex Type PVID Description
GE1/0/1              UP   1G(a)   F(a)   A    10   PC-SYN
GE1/0/2              DOWN auto    A      A    1
XGE1/0/49            UP   10G     F      T    1    uplink-syn
`;
const MACS = 'MAC Address      VLAN ID    State            Port/NICKNAME            Aging\n0011-2233-4401   10         Learned          GE1/0/1                  Y\n';
const OUT = { 'display version': 'H3C Comware Software, Version 7.1.070, Release 6616P01\nH3C S6520X-30QC-EI uptime is 0 weeks, 3 days, 2 hours, 1 minute', 'display interface brief': BRIEF, 'display mac-address': MACS,
  'display vlan brief': 'VLAN ID   Name                            Port\n1         VLAN 0001                       GE1/0/2\n10        Users-SYN                       GE1/0/1\n', 'display arp': 'IP address      MAC address    VLAN/VSI name Interface                Aging Type\n10.7.10.21      0011-2233-4401 10            GE1/0/1                  20    D\n' };
const INTR = { ok: false, kind: 'interrupted', error: CLI.INTERRUPTED };

async function setup(o = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-netob-')), secrets = path.join(dir, 'secrets.json'); fs.writeFileSync(secrets, '{}', { mode: 0o600 });
  const state = await createState({ dir: path.join(dir, 'state') });
  const config = { netops: { enabled: false, platform_ip: '10.0.0.50' }, state_dir: path.join(dir, 'state') };
  Object.defineProperty(config, 'secrets', { value: {}, enumerable: false, writable: true });
  Object.defineProperty(config, '_paths', { value: { secrets }, enumerable: false });
  const wx = fakeWx(), reqs = [], S = { active: 0, max: 0, hook: null }, logs = [];
  const runner = async (req) => {
    if (req.op === 'version') return { ok: true, netmiko: '4', paramiko: '3', python: '3' };
    if (req.op === 'hostkey') return { ok: true, type: 'ssh-rsa', key: 'AAAA' + req.host, fingerprint: 'SHA256:syn-' + req.host };
    if (req.op !== 'run') return { ok: false, kind: 'input', error: 'unknown op' };
    reqs.push(JSON.parse(JSON.stringify(Object.assign({}, req, { password: req.password ? '<set>' : '' }))));
    S.active++; S.max = Math.max(S.max, S.active);
    try {
      await new Promise((r) => setImmediate(r));
      if (S.hook) { const h = await S.hook(req); if (h) return h; }
      if (req.host === '10.20.30.2') return wx.fn(req);
      return { ok: true, prompt: '<SW-SYN>', results: req.commands.map((c) => ({ command: c, output: OUT[c] || '', ms: 40 })) };
    } finally { S.active--; }
  };
  const log = { info: (m, x) => logs.push([m, x]), warn: (m, x) => logs.push([m, x]), error() {}, every: (k, ms, l, m, x) => logs.push([m, x]) };
  const snaps = new Map(), polled = [];
  const poller = { snapshot: (id) => snaps.get(id) || null, snapshots: () => Object.fromEntries(snaps), stats: () => ({}), forget() {}, start() {},
    pollDevice: async (id) => { polled.push(id); const s = o.fgtSnap ? o.fgtSnap(id) : { device_id: id, at: Date.now(), ok: true, sources: ['ping', 'api'], errors: [], system: { model: 'FortiGate 100F', version: 'v7.2.8' }, dhcp: [{}, {}], arp: [{}], interfaces: [{ name: 'port1' }] }; snaps.set(id, s); return s; } };
  const N = routes.createNetops({ state, config, log, poller, cliRunner: runner });
  const api = fakeApi({ realRanks: true }), sched = [], deps = { state, config, log, netops: N, noTimers: o.timers ? false : true, schedule: o.timers ? (fn, ms) => { sched.push({ fn, ms }); return { unref() {} }; } : undefined, netProbe: o.probe };
  routes.register(api, deps); H3C.register(api, deps); W.register(api, deps); PF.register(api, deps); NO.register(api, deps);
  return { api, N, deps, state, reqs, S, wx, logs, sched, polled, snaps, config, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
// an H3C switch with a read-only login and a trusted host key
async function addSwitch(t, id = 'dc-sw-core', ip = '10.0.100.1') {
  t.N.inventory.put({ id, name: id.toUpperCase(), vendor: 'h3c-comware', ip, site: 'DC (synthetic)', role: 'core' }, 'admin');
  t.N.inventory.setCredentials(id, { ssh: { username: 'zyb-ro', password: 'Synthetic-ro-1' } }, 'admin');
  const k = await t.N.cli.fetchHostKey(id); t.N.cli.trustHostKey(id, k.fingerprint, 'admin');
}
async function addWx(t) {
  t.N.inventory.put({ id: 'wx-riyadh-ho', name: 'WX-riyadh-ho', vendor: 'h3c-comware', ip: '10.20.30.2', site: 'HQ (synthetic)', role: 'wlc' }, 'admin');
  t.N.inventory.setCredentials('wx-riyadh-ho', { ssh: { username: 'zyb-ro', password: 'Synthetic-ro-1' } }, 'admin');
  const k = await t.N.cli.fetchHostKey('wx-riyadh-ho'); t.N.cli.trustHostKey('wx-riyadh-ho', k.fingerprint, 'admin');
}
const U = '/api/soc/netops/net-onboard';

/* ------------------------------------------------------------------------------------------------ Fix 1 */
test('Fix 1: a helper ended by SIGTERM is kind "interrupted" (SIGKILL stays an error)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentra-sig-')), helper = (sig) => { const f = path.join(dir, sig + '.js'); fs.writeFileSync(f, `process.stdin.resume(); setTimeout(() => process.kill(process.pid, '${sig}'), 30);`); return f; };
  try {
    const term = await CLI.realRunner({ netops: { cli: { python: process.execPath, helper: helper('SIGTERM') } } })({ op: 'version' }, 10000);
    assert.equal(term.ok, false); assert.equal(term.kind, 'interrupted', 'SIGTERM → interrupted: ' + JSON.stringify(term));
    assert.match(term.error, /^the read was interrupted - the SIEM service was stopped or restarted \(e\.g\. during an update\) while it ran; it will be read again shortly$/);
    for (const sig of ['SIGINT', 'SIGHUP']) assert.equal((await CLI.realRunner({ netops: { cli: { python: process.execPath, helper: helper(sig) } } })({ op: 'version' }, 10000)).kind, 'interrupted', sig);
    const kill = await CLI.realRunner({ netops: { cli: { python: process.execPath, helper: helper('SIGKILL') } } })({ op: 'version' }, 10000);
    assert.equal(kill.kind, 'error'); assert.match(kill.error, /killed by SIGKILL/);
    assert.ok(CLI.isInterrupted('helper failed: no answer - killed by SIGTERM'), 'an error stored before the fix reads as interrupted');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('Fix 1: WX controller - an interrupted read is not the controller\'s error; last data kept, a calm note; a legacy SIGTERM error reads as interrupted', async () => {
  const t = await setup(); try {
    await addWx(t);
    const ok = await t.api.call('POST', '/api/soc/netops/h3c-wlan/controllers/wx-riyadh-ho/read', { role: 'operator' }); assert.equal(ok.status, 200, JSON.stringify(ok.body));
    const before = (await t.api.call('GET', '/api/soc/netops/h3c-wlan', { role: 'viewer' })).body; assert.ok(before.aps.length > 0);
    t.S.hook = async () => INTR;
    const r = await t.api.call('POST', '/api/soc/netops/h3c-wlan/controllers/wx-riyadh-ho/read', { role: 'operator' }); assert.equal(r.status, 503); assert.match(r.body.error, /interrupted/);
    await t.deps.h3cWlan.pollAll();   // the poll after an interrupted read does not store it as the error either
    const v = (await t.api.call('GET', '/api/soc/netops/h3c-wlan', { role: 'viewer' })).body, c = v.controllers[0];
    assert.equal(c.error, '', 'not stored as the controller\'s error'); assert.ok(c.interrupted_at, 'interrupted_at kept'); assert.match(c.interrupted_note, /read again shortly/);
    assert.equal(v.aps.length, before.aps.length, 'the last good data stays');
    assert.ok(t.N.cli.interrupted('wx-riyadh-ho'), 'the CLI remembers it for the catch-up');
    // a controller still holding the error stored before the fix
    const s = t.state.collection('h3cwlan_snap'), x = s.get('wx-riyadh-ho'); s.put(Object.assign({}, x, { interrupted_at: undefined, error: 'helper failed: no answer - killed by SIGTERM', error_at: Date.now() }));
    const c2 = (await t.api.call('GET', '/api/soc/netops/h3c-wlan', { role: 'viewer' })).body.controllers[0]; assert.equal(c2.error, ''); assert.ok(c2.interrupted_at);
  } finally { t.done(); }
});

test('Fix 1: H3C switch - interrupted is kept as interrupted_at, the last read stays; the shutdown hook marks running reads; the catch-up reads it again ~2 min after the start', async () => {
  const t = await setup({ timers: true }); try {
    await addSwitch(t);
    assert.equal(t.sched.length, 1, 'one catch-up scheduled'); assert.equal(t.sched[0].ms, 120000, 'about 2 minutes after the start');
    assert.equal((await t.api.call('POST', '/api/soc/netops/h3c/switches/dc-sw-core/read', { role: 'operator' })).status, 200);
    t.S.hook = async () => INTR;
    const r = await t.api.call('POST', '/api/soc/netops/h3c/switches/dc-sw-core/read', { role: 'operator' }); assert.equal(r.status, 503);
    let row = (await t.api.call('GET', '/api/soc/netops/h3c', { role: 'viewer' })).body.switches[0];
    assert.equal(row.read_error, null, 'not the switch\'s error'); assert.ok(row.interrupted_at); assert.ok(row.read_at, 'the last read stays');
    // a session running when the engine stops: marked interrupted, and no new one starts
    let release; t.S.hook = () => new Promise((res) => { release = () => res(INTR); });
    const running = t.N.cli.run('dc-sw-core', ['display version'], { by: 'system:x', via: 'h3c' }).catch((e) => e);
    await new Promise((r2) => setTimeout(r2, 20));
    t.state.collection('netops_cli_interrupted').remove('dc-sw-core');
    const st = t.N.cli.stop(); assert.deepEqual(st.interrupted.map((x) => x.device), ['dc-sw-core']); assert.ok(t.N.cli.interrupted('dc-sw-core'));
    release(); const e = await running; assert.equal(e.kind, 'interrupted');
    await assert.rejects(t.N.cli.run('dc-sw-core', ['display version'], {}), (x) => x.kind === 'interrupted' && x.code === 503);
  } finally { t.done(); }
  // the catch-up on a fresh engine: the device whose last read was interrupted is read again
  const t2 = await setup({ timers: true }); try {
    await addSwitch(t2);
    t2.state.collection('h3c_reads').put({ id: 'dc-sw-core', at: Date.now() + 1000, ports: [], by: 'x' });   // a read newer than the start …
    t2.state.collection('portmap_reads').put({ id: 'dc-sw-core', at: Date.now() + 1000, ports: [], macs: [] });
    t2.state.collection('netops_cli_interrupted').put({ id: 'dc-sw-core', via: 'h3c', at: Date.now() });   // … but the last one was interrupted
    t2.reqs.length = 0; const r = await t2.deps.netOnboard.catchUp({ gapMs: 0 });
    assert.deepEqual(r.read.map((x) => x.device), ['dc-sw-core']); assert.equal(r.read[0].results[0].area, 'switch_manager'); assert.equal(r.read[0].results[0].state, 'ok');
    assert.equal(r.read[0].results.length, 1, 'only the interrupted area (the port map read is newer than the start)');
    assert.ok(!t2.N.cli.interrupted('dc-sw-core'), 'read again: no longer interrupted');
    assert.deepEqual((await t2.deps.netOnboard.catchUp({ gapMs: 0 })).read, [], 'nothing left to catch up');
    // the scheduled job runs the same catch-up, guarded
    await t2.sched[0].fn();
  } finally { t2.done(); }
});

test('Fix 1: rogue Sync now keeps an interrupted switch read as a calm note, not an error', async () => {
  const t = await setup(); try {
    await addSwitch(t);
    t.S.hook = async () => INTR;
    t.N.rogue.sync({ user: 'op-syn' }); await t.N.rogue._job();
    const sw = t.N.rogue.health().switches.find((x) => x.id === 'dc-sw-core');
    assert.equal(sw.error, ''); assert.match(sw.interrupted, /interrupted/); assert.equal(t.N.rogue.health().last_sync.failed, 0);
  } finally { t.done(); }
});

/* ------------------------------------------------------------------------------------------------ Fix 2 */
test('Fix 2: the switch read is essentials first, budgeted per command count, partial past its deadline with stale views and timings', async () => {
  const t = await setup(); try {
    await addSwitch(t);
    assert.equal((await t.api.call('POST', '/api/soc/netops/h3c/switches/dc-sw-core/read', { role: 'operator' })).status, 200);
    const first = t.reqs.filter((r) => r.op === 'run');
    assert.deepEqual(first[0].commands, H3C.READ_ESSENTIAL); assert.equal(first[0].commands[0], 'display version', 'essentials first');
    assert.deepEqual(first[1].commands.slice(-2), ['display arp', 'display mac-address'], 'the heaviest tables last');
    assert.equal(first[0].deadline_s, H3C.sessionFor(8) - 30); assert.ok(H3C.sessionFor(8) > 150 && H3C.sessionFor(20) === 600, 'more than the default 150 s, at most 600 s');
    // the next read: the detail session dies at its time limit, and the essentials' last command was not run in time
    t.S.hook = async (req) => {
      if (req.commands.includes('display mac-address')) return { ok: false, kind: 'timeout', error: 'the SSH session took longer than 270 s' };
      return { ok: true, prompt: '<SW>', results: req.commands.map((c, i) => (i === req.commands.length - 1 ? { command: c, skipped: 'not run: the session\'s 270 s were used by the commands before it', ms: 0 } : { command: c, output: OUT[c] || '', ms: c === 'display interface brief' ? 95000 : 50 })) };
    };
    const r = await t.api.call('POST', '/api/soc/netops/h3c/switches/dc-sw-core/read', { role: 'operator' });
    assert.equal(r.status, 200, 'the read is not lost: ' + JSON.stringify(r.body)); assert.match(r.body.warning, /display stp brief: not run in time/); assert.match(r.body.warning, /took longer than 270 s/);
    assert.equal(r.body.ports, 3, 'ports read this time'); assert.equal(r.body.macs, 1, 'the MAC table kept from the last good read');
    const row = (await t.api.call('GET', '/api/soc/netops/h3c', { role: 'viewer' })).body.switches[0];
    assert.ok(row.stale.includes('display mac-address') && row.stale.includes('display stp brief')); assert.equal(row.read_error, null);
    assert.equal(row.timings.find((x) => x.command === 'display interface brief').ms, 95000, 'per-command times kept');
    // the troubleshooter names the slowest command from the timings
    const w = (await t.api.call('GET', U + '/devices/dc-sw-core/why', { role: 'analyst' })).body;
    assert.ok(w.findings.some((f) => f.rule === 'session-too-long' && /display interface brief" \(95 s\)/.test(f.cause)), JSON.stringify(w.findings));
  } finally { t.done(); }
});

test('Fix 2: the Integration Hub\'s Test is a short read - display version only; operator, audited', async () => {
  const t = await setup(); try {
    await addSwitch(t); t.reqs.length = 0;
    assert.equal((await t.api.call('POST', '/api/soc/netops/h3c/switches/dc-sw-core/test', { role: 'viewer' })).status, 403);
    const r = await t.api.call('POST', '/api/soc/netops/h3c/switches/dc-sw-core/test', { role: 'operator', user: 'op-syn' });
    assert.equal(r.status, 200); assert.equal(r.body.model, 'S6520X-30QC-EI');
    assert.equal(t.reqs.length, 1); assert.deepEqual(t.reqs[0].commands, ['display version']); assert.ok(!t.reqs[0].deadline_s || t.reqs[0].deadline_s <= 120, 'a short session');
    assert.ok(t.api.audits.some((a) => a.action === 'netops.h3c.test' && a.target === 'dc-sw-core' && a.user === 'op-syn'));
  } finally { t.done(); }
});

/* ------------------------------------------------------------------------------------------------ the assistant */
test('assistant step 1: validation 400s name the field; duplicates and a public IP; admin only; audited', async () => {
  const t = await setup(); try {
    await addSwitch(t);
    const S = (b, role = 'admin') => t.api.call('POST', U + '/start', { role, user: 'adm-syn', body: b });
    assert.equal((await S({ type: 'h3c-switch', name: 'SW-NEW', ip: '10.0.1.9' }, 'operator')).status, 403, 'an operator cannot add');
    assert.equal((await S({ type: 'h3c-switch', name: 'SW-NEW', ip: '10.0.1.9' }, 'viewer')).status, 403);
    const cases = [[{ name: 'x', ip: '10.0.1.9' }, /^type is required/], [{ type: 'juniper', name: 'SW', ip: '10.0.1.9' }, /^type/], [{ type: 'h3c-switch', ip: '10.0.1.9' }, /^name is required/],
      [{ type: 'h3c-switch', name: 'SW-NEW', ip: '10.0.1' }, /^ip:/], [{ type: 'h3c-switch', name: 'SW-NEW', ip: '10.0.100.1' }, /^ip: 10\.0\.100\.1 is already used by DC-SW-CORE/],
      [{ type: 'h3c-switch', name: 'dc-sw-core', ip: '10.0.1.9' }, /^name: .*already used/], [{ type: 'h3c-switch', name: 'SW-NEW', ip: '81.2.3.4' }, /^confirm_public:/],
      [{ type: 'h3c-switch', name: 'SW-NEW', ip: '10.0.1.9', role: 'wlc' }, /^role:/], [{ type: 'h3c-switch', name: 'SW-NEW', ip: '10.0.1.9', extra: '<b>' , password: 'x' }, null]];
    for (const [b, re] of cases) { const r = await S(b); if (re) { assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re); } else assert.equal(r.status, 200, JSON.stringify(r.body)); }
    const d = t.N.inventory.get('sw-new'); assert.ok(d && d.vendor === 'h3c-comware' && d.role === 'access'); assert.equal(d.extra, undefined, 'undeclared fields dropped');
    assert.equal((await S({ type: 'fortigate', name: 'FGT-PUB', ip: '81.2.3.4', confirm_public: true })).status, 200, 'a public IP once confirmed');
    const a = t.api.audits.find((x) => x.action === 'netops.onboard.start' && x.target === 'sw-new'); assert.ok(a && a.user === 'adm-syn' && a.detail.ip === '10.0.1.9', JSON.stringify(a));   // the server adds the role and the IP to every audit record
    const dv = (await t.api.call('GET', U + '/devices/sw-new', { role: 'viewer' })).body; assert.equal(dv.current, 'reach', 'resumes at step 2');
  } finally { t.done(); }
});

test('assistant step 2: reachability mapped to its fix - timed out names the platform server, refused, unreachable', async () => {
  let code = 'timeout'; const t = await setup({ probe: async () => ({ code, detail: code === 'unreachable' ? 'EHOSTUNREACH' : '' }) }); try {
    await addSwitch(t);
    assert.equal((await t.api.call('POST', U + '/devices/dc-sw-core/reach', { role: 'viewer' })).status, 403);
    let r = (await t.api.call('POST', U + '/devices/dc-sw-core/reach', { role: 'operator', user: 'op-syn' })).body;
    assert.equal(r.state, 'fail'); assert.equal(r.kind, 'timeout'); assert.match(r.fix, /firewall or the route between the platform server \(10\.0\.0\.50\) and the device's management IP 10\.0\.100\.1/); assert.match(r.fix, /TCP 22/);
    code = 'refused'; r = (await t.api.call('POST', U + '/devices/dc-sw-core/reach', { role: 'operator' })).body; assert.match(r.fix, /SSH is not enabled/); assert.match(r.fix, /ssh server enable/);
    code = 'unreachable'; r = (await t.api.call('POST', U + '/devices/dc-sw-core/reach', { role: 'operator' })).body; assert.match(r.fix, /no route to 10\.0\.100\.1/);
    code = 'open'; r = (await t.api.call('POST', U + '/devices/dc-sw-core/reach', { role: 'operator' })).body; assert.equal(r.state, 'pass');
    // a FortiGate: the API port and the HTTPS wording
    t.N.inventory.put({ id: 'fgt-syn', name: 'FGT-SYN', vendor: 'fortigate', ip: '10.0.0.1', role: 'firewall' }, 'admin');
    code = 'refused'; r = (await t.api.call('POST', U + '/devices/fgt-syn/reach', { role: 'operator' })).body; assert.equal(r.port, 443); assert.match(r.fix, /HTTPS administration is not enabled/);
    assert.ok(t.api.audits.some((a) => a.action === 'netops.onboard.reach' && a.detail.state === 'fail' && a.detail.kind === 'timeout' && a.user === 'op-syn'));
    assert.match(NO.reachText({ code: 'timeout' }, { ip: '10.1.1.1', port: 22, access: 'ssh', platformIp: '10.9.9.9' }).fix, /10\.9\.9\.9/);
  } finally { t.done(); }
});

test('assistant steps 3-6: commands with no secret; host-key trust admin only; the login test failures mapped; progress stored and audited', async () => {
  const t = await setup(); try {
    t.N.inventory.put({ id: 'sw-syn', name: 'SW-SYN', vendor: 'h3c-comware', ip: '10.0.1.9', role: 'access' }, 'admin');
    const cm = (await t.api.call('GET', U + '/devices/sw-syn/commands', { role: 'operator' })).body;
    const acc = cm.blocks.find((b) => b.id === 'account'); assert.ok(acc.lines.includes('local-user zyb-ro class manage') && acc.lines.includes(' authorization-attribute user-role network-operator') && acc.lines.includes(' service-type ssh'));
    assert.ok(cm.blocks.some((b) => b.id === 'ssh-user' && b.lines.includes('ssh user zyb-ro service-type stelnet authentication-type password') && b.lines.includes('line vty 0 63')));
    assert.ok(cm.blocks.find((b) => b.id === 'syslog').lines.some((l) => /info-center loghost 10\.0\.0\.50/.test(l)), 'the platform server filled in');
    assert.equal((await t.api.call('GET', U + '/devices/sw-syn/commands', { role: 'viewer' })).status, 403);
    // step 3 done (admin, audited); a viewer may not
    assert.equal((await t.api.call('POST', U + '/devices/sw-syn/step', { role: 'operator', body: { step: 'account', state: 'done' } })).status, 403);
    assert.equal((await t.api.call('POST', U + '/devices/sw-syn/step', { role: 'admin', body: { step: 'account', state: 'skipped' } })).status, 400);
    assert.match((await t.api.call('POST', U + '/devices/sw-syn/step', { role: 'admin', body: { step: 'nope', state: 'done' } })).body.error, /^step/);
    assert.equal((await t.api.call('POST', U + '/devices/sw-syn/step', { role: 'admin', user: 'adm-syn', body: { step: 'account', state: 'done' } })).status, 200);
    assert.ok(t.state.collection('netops_net_onboard').get('sw-syn').steps.account.by === 'adm-syn', 'progress stored');
    assert.ok(t.api.audits.some((a) => a.action === 'netops.onboard.step' && a.target === 'sw-syn' && a.detail.step === 'account'));
    // the login test before credentials / host key says which step
    let lt = (await t.api.call('POST', U + '/devices/sw-syn/login-test', { role: 'operator' })).body; assert.equal(lt.fix_step, 'credentials');
    t.N.inventory.setCredentials('sw-syn', { ssh: { username: 'zyb-ro', password: 'Synthetic-ro-1' } }, 'admin');
    lt = (await t.api.call('POST', U + '/devices/sw-syn/login-test', { role: 'operator' })).body; assert.equal(lt.fix_step, 'hostkey');
    // host key: read and trust are admin only (the existing routes)
    assert.equal((await t.api.call('POST', '/api/soc/netops/devices/sw-syn/ssh/hostkey', { role: 'operator' })).status, 403);
    const k = (await t.api.call('POST', '/api/soc/netops/devices/sw-syn/ssh/hostkey', { role: 'admin' })).body;
    assert.equal((await t.api.call('POST', '/api/soc/netops/devices/sw-syn/ssh/trust', { role: 'operator', body: { fingerprint: k.fingerprint } })).status, 403);
    assert.equal((await t.api.call('POST', '/api/soc/netops/devices/sw-syn/ssh/trust', { role: 'admin', body: { fingerprint: k.fingerprint } })).status, 200);
    // the login test's failures
    t.S.hook = async () => ({ ok: false, kind: 'auth', error: 'login refused: wrong username / password, or the account may not log in over SSH' });
    lt = (await t.api.call('POST', U + '/devices/sw-syn/login-test', { role: 'operator', user: 'op-syn' })).body; assert.equal(lt.state, 'fail'); assert.equal(lt.rule, 'auth'); assert.match(lt.fix, /service-type ssh/);
    t.S.hook = async () => INTR; lt = (await t.api.call('POST', U + '/devices/sw-syn/login-test', { role: 'operator' })).body; assert.equal(lt.rule, 'interrupted'); assert.equal(lt.state, 'warn', 'interrupted is calm');
    t.S.hook = async () => ({ ok: false, kind: 'timeout', error: 'no SSH answer from 10.0.1.9:22 (timed out)' }); lt = (await t.api.call('POST', U + '/devices/sw-syn/login-test', { role: 'operator' })).body; assert.equal(lt.rule, 'timeout'); assert.equal(lt.fix_step, 'reach');
    t.S.hook = null; t.reqs.length = 0;
    lt = (await t.api.call('POST', U + '/devices/sw-syn/login-test', { role: 'operator' })).body; assert.equal(lt.state, 'pass'); assert.match(lt.detail, /S6520X-30QC-EI/);
    assert.deepEqual(t.reqs.map((r) => r.commands), [['display version']], 'one short read-only command');
    assert.ok(t.api.audits.some((a) => a.action === 'netops.onboard.login_test' && a.detail.state === 'pass'));
    const dv = (await t.api.call('GET', U + '/devices/sw-syn', { role: 'viewer' })).body;
    assert.deepEqual(dv.steps.filter((s) => ['identity', 'account', 'credentials', 'hostkey', 'login'].includes(s.key)).map((s) => s.state), ['pass', 'pass', 'pass', 'pass', 'pass']);
    assert.ok(!JSON.stringify(dv).includes('Synthetic-ro-1') && !JSON.stringify(t.logs).includes('Synthetic-ro-1'), 'the password is never returned or logged');
    // Cisco: privilege 15 is a warning with the least-privilege fix
    t.N.inventory.put({ id: 'cis-syn', name: 'CIS-SYN', vendor: 'cisco-ios', ip: '10.0.1.20', role: 'access' }, 'admin'); t.N.inventory.setCredentials('cis-syn', { ssh: { username: 'ro', password: 'Synthetic-ro-1' } }, 'admin');
    const k2 = await t.N.cli.fetchHostKey('cis-syn'); t.N.cli.trustHostKey('cis-syn', k2.fingerprint, 'admin');
    t.S.hook = async (req) => ({ ok: true, prompt: 'c#', results: req.commands.map((c) => ({ command: c, output: c === 'show privilege' ? 'Current privilege level is 15' : 'Cisco IOS Software, Version 15.2(7)E' })) });
    lt = (await t.api.call('POST', U + '/devices/cis-syn/login-test', { role: 'operator' })).body; assert.equal(lt.state, 'warn'); assert.equal(lt.rule, 'privilege');
  } finally { t.done(); }
});

test('Sync now: fans out per device type, one SSH session at a time, per-area results; where it syncs; operator only', async () => {
  const t = await setup(); try {
    await addSwitch(t); await addWx(t);
    t.N.inventory.put({ id: 'fgt-syn', name: 'FGT-SYN', vendor: 'fortigate', ip: '10.0.0.1', role: 'firewall' }, 'admin');
    t.N.inventory.setCredentials('fgt-syn', { api: { token: 'SyntheticToken0123456789', fingerprint256: 'ab'.repeat(32) } }, 'admin');
    assert.equal((await t.api.call('POST', U + '/devices/dc-sw-core/sync', { role: 'viewer' })).status, 403);
    t.reqs.length = 0;
    const r = (await t.api.call('POST', U + '/devices/dc-sw-core/sync', { role: 'operator', user: 'op-syn' })).body; assert.equal(r.started, true);
    assert.equal((await t.api.call('POST', U + '/devices/dc-sw-core/sync', { role: 'operator' })).body.started, false, 'one sync per device at a time');
    await t.deps.netOnboard._sync('dc-sw-core');
    assert.equal(t.S.max, 1, 'never two SSH sessions at once');
    assert.deepEqual(t.reqs.map((x) => x.commands[0]), ['display version', 'display link-aggregation summary', 'display interface brief'], 'Switch Manager (two sessions), then the Port Map');
    const p = t.state.collection('netops_net_onboard').get('dc-sw-core').steps.sync; assert.deepEqual(p.results.map((x) => [x.area, x.state]), [['switch_manager', 'ok'], ['port_map', 'ok']]);
    assert.ok(t.api.audits.some((a) => a.action === 'netops.onboard.sync' && a.target === 'dc-sw-core' && a.user === 'op-syn'));
    const dv = (await t.api.call('GET', U + '/devices/dc-sw-core', { role: 'viewer' })).body, A = Object.fromEntries(dv.areas.map((a) => [a.key, a]));
    assert.deepEqual(Object.keys(A), ['switch_manager', 'port_map', 'rogue', 'patch', 'netmap', 'syslog', 'sflow']);
    assert.equal(A.switch_manager.state, 'ok'); assert.equal(A.port_map.state, 'ok'); assert.equal(A.patch.state, 'ok'); assert.match(A.patch.detail, /7\.1\.070/);
    assert.equal(A.switch_manager.page, 'h3c-switches.html'); assert.equal(A.syslog.state, 'unknown', 'Log Sources not on this test engine: unknown, never invented');
    t.reqs.length = 0; t.deps.netOnboard.sync('wx-riyadh-ho', { user: 'op-syn' }); await t.deps.netOnboard._sync('wx-riyadh-ho');
    assert.equal(t.reqs.length, 1); assert.ok(t.reqs[0].commands.includes('display wlan ap all'));
    const wx = (await t.api.call('GET', U + '/devices/wx-riyadh-ho', { role: 'viewer' })).body; assert.deepEqual(wx.areas.map((a) => a.key), ['wireless', 'patch', 'ops', 'syslog']); assert.equal(wx.areas[0].state, 'ok');
    t.deps.netOnboard.sync('fgt-syn', { user: 'op-syn' }); await t.deps.netOnboard._sync('fgt-syn');
    assert.deepEqual(t.polled, ['fgt-syn'], 'a FortiGate: the poller');
    const fg = (await t.api.call('GET', U + '/devices/fgt-syn', { role: 'viewer' })).body, F = Object.fromEntries(fg.areas.map((a) => [a.key, a]));
    assert.deepEqual(Object.keys(F), ['poller', 'fgt_admin', 'rogue', 'patch', 'cert', 'syslog']); assert.equal(F.poller.state, 'ok'); assert.match(F.poller.detail, /DHCP 2 · ARP 1/); assert.equal(F.cert.state, 'ok');
  } finally { t.done(); }
});

test('troubleshooter rules: each cause and its next step', () => {
  const D = (x) => NO.diagnose(x);
  assert.equal(D({ error: 'no SSH answer from 10.0.100.1:22 (timed out)' }).rule, 'timeout');
  assert.equal(D({ error: 'SSH is not open on 10.0.100.1:22 (connection refused)' }).rule, 'refused');
  assert.equal(D({ kind: 'hostkey-changed', error: 'x' }).step, 'hostkey');
  const au = D({ kind: 'auth', error: 'login refused: wrong username / password' }); assert.equal(au.rule, 'auth'); assert.match(au.next, /service-type ssh/);
  assert.equal(D({ error: 'helper failed: no answer - killed by SIGTERM' }).rule, 'interrupted');
  assert.equal(D({ kind: 'missing', error: 'Netmiko is not installed' }).rule, 'helper-missing');
  const st = D({ error: 'the SSH session took longer than 150 s', timings: [{ command: 'display arp', ms: 20000, state: 'ok' }, { command: 'display mac-address', ms: 118000, state: 'ok' }] });
  assert.equal(st.rule, 'session-too-long'); assert.match(st.cause, /"display mac-address" \(118 s\)/);
  assert.equal(D({ type: 'fortigate', error: 'api status: the certificate does not match the pinned fingerprint' }).rule, 'cert');
  assert.match(D({ type: 'fortigate', error: 'api status: certificate' }).next, /Re-pin certificate/);
  assert.equal(D({ type: 'fortigate', error: 'api status: HTTP 401', platformIp: '10.0.0.50' }).rule, 'api-key');
  assert.match(D({ type: 'fortigate', error: 'HTTP 403 forbidden', platformIp: '10.0.0.50' }).next, /10\.0\.0\.50/);
  assert.equal(D({ error: 'another SSH session to X is running' }).rule, 'busy');
  assert.equal(D({ error: 'something odd' }).rule, 'unknown');
  assert.ok(NO.isPrivate('10.1.2.3') && NO.isPrivate('172.20.0.1') && NO.isPrivate('192.168.1.1') && !NO.isPrivate('172.32.0.1') && !NO.isPrivate('8.8.8.8'));
});

test('summary for Operations Command: counts per state / type / area, failing devices with reason and assistant link, interrupted calm; any role', async () => {
  const t = await setup(); try {
    await addSwitch(t); await addWx(t);
    t.N.inventory.put({ id: 'sw-nokey', name: 'SW-"x&y', vendor: 'h3c-comware', ip: '10.0.1.30', role: 'access' }, 'admin');
    await t.deps.h3cInstance.read('dc-sw-core', 'x'); await t.N.portmap.read('dc-sw-core', 'x');
    t.S.hook = async () => INTR; await t.api.call('POST', '/api/soc/netops/h3c-wlan/controllers/wx-riyadh-ho/read', { role: 'operator' }); t.S.hook = null;
    t.N.inventory.put({ id: 'fgt-bad', name: 'FGT-BAD', vendor: 'fortigate', ip: '10.0.0.9', role: 'firewall' }, 'admin');
    t.N.inventory.setCredentials('fgt-bad', { api: { token: 'SyntheticToken0123456789' } }, 'admin');
    t.snaps.set('fgt-bad', { device_id: 'fgt-bad', at: Date.now(), ok: false, sources: ['ping'], errors: ['api: unable to verify the first certificate'] });
    const r = await t.api.call('GET', '/api/soc/netops/onboarding/summary', { role: 'viewer' }); assert.equal(r.status, 200);
    const s = r.body; assert.equal(s.total, 4);
    assert.equal(s.onboarded + s.in_progress + s.failing, 4);
    assert.deepEqual(s.by_type['h3c-switch'].total, 2); assert.equal(s.by_type['h3c-wlc'].total, 1); assert.equal(s.by_type.fortigate.total, 1); assert.equal(s.by_type.other.total, 0);
    assert.equal(s.by_area.switch_manager.ok, 1); assert.equal(s.by_area.switch_manager.failing, 1, 'the switch without a login');
    const fg = s.failing_devices.find((x) => x.id === 'fgt-bad'); assert.ok(fg, JSON.stringify(s.failing_devices)); assert.match(fg.reason, /does not trust the FortiGate's certificate/); assert.equal(fg.step, 'hostkey');
    assert.equal(fg.link, 'connections.html?onboard=fgt-bad&step=hostkey#netonboard');
    const nk = s.failing_devices.find((x) => x.id === 'sw-nokey'); assert.equal(nk.step, 'credentials'); assert.equal(nk.name, 'SW-"x&y', 'names are data (the page escapes them)');
    assert.ok(!s.failing_devices.some((x) => x.id === 'wx-riyadh-ho'), 'interrupted is not failing');
    assert.deepEqual(s.calm.map((x) => x.id), ['wx-riyadh-ho']); assert.match(s.calm[0].note, /read again shortly/); assert.ok(s.by_area.wireless.interrupted === 1 && s.by_area.wireless.failing === 0);
    assert.ok(!JSON.stringify(s).includes('SyntheticToken'), 'no secret in the summary');
  } finally { t.done(); }
});
