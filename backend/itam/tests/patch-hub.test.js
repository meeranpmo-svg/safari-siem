// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Unified Patch Management (engine/patch-hub.js): every class of IT asset in one view - servers from Update Studio, desktops from
// Endpoint Central, Cisco switches from Cisco Update Manager, firewalls and databases against the administrator's baseline, the
// scanner's vendor-fix findings aged against the SLA (overdue), end of life on top; status = the worst source; an asset no source
// measures is "not measured", never current; the priority itemised; coverage per class; the policy admin-only and validated;
// exceptions (reason, compensating control, <= 180 days) decided by a different named person, never a service identity, ending on
// their date; roles and the audit records. SYNTHETIC assets only.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { registerDuty } = require('../engine/duty');
const { cmpVer, classOf } = require('../engine/patch-hub');

const ADM = { user: 'syed', role: 'admin' }, ADM2 = { user: 'adam.syn', role: 'admin' }, OP = { user: 'nora.syn', role: 'operator' }, VW = { user: 'vera.syn', role: 'viewer' };
const D = 86400000, T0 = Date.parse('2026-11-14T06:00:00Z');
const ASSETS = [
  { id: 'a-win1', name: 'WIN-APP01', type: 'server', os: 'Windows Server 2019', criticality: 'critical', environment: 'production', mgmt_ip: '10.9.0.11' },
  { id: 'a-sol', name: 'SOL-DB01', type: 'server', os: 'Oracle Solaris 11.4', criticality: 'high', environment: 'production' },
  { id: 'a-pc1', name: 'FIN-PC-07', type: 'laptop', os: 'Windows 11 Pro' },
  { id: 'a-pc2', name: 'HR-PC-02', type: 'desktop', os: 'Windows 11 Pro' },
  { id: 'a-pc3', name: 'OLD-PC-01', type: 'desktop', os: 'Windows 7 Professional' },
  { id: 'a-sw1', name: 'core-sw1', type: 'network', vendor: 'Cisco', os: 'IOS-XE', criticality: 'high' },
  { id: 'a-sw2', name: 'acc-sw9', type: 'switch', vendor: 'Aruba', firmware: '16.10.0011' },
  { id: 'a-fw1', name: 'FW-EDGE', type: 'firewall', vendor: 'Fortinet', model: 'FortiGate 200F', firmware: '7.2.8', criticality: 'critical', mgmt_ip: '10.9.0.1' },
  { id: 'a-fw2', name: 'FW-BR2', type: 'firewall', vendor: 'Fortinet', model: 'FortiGate 60F', firmware: '7.4.5' },
  { id: 'a-prn', name: 'PRN-01', type: 'printer' },
];
async function setup(t) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  for (const a of ASSETS) e.app.store.collection('assets').put(Object.assign({ status: 'in_use' }, a));
  const clock = { t: T0 };
  registerDuty(e.app.srv, e.app, { noTimer: true, now: () => clock.t, usHosts: () => [],
    usEc: () => ({ computers: [{ name: 'WIN-APP01', asset_id: 'a-win1', health: 'highly vulnerable', missing: 6, critical: 2, installed: 90, last_contact: T0 - D }], patches: [] }) });
  // the other sources, as the platform holds them (synthetic)
  e.app.addons.manageengine = { computers: () => ({ computers: [
    { name: 'FIN-PC-07', asset_id: 'a-pc1', missing: 3, critical: 1, last_contact: T0 - D },
    { name: 'HR-PC-02', missing: 0, critical: 0, last_contact: T0 - 2 * D },
    { name: 'OLD-PC-01', missing: 0, critical: 0, last_contact: T0 - 30 * D }] }) };
  e.app.addons.ciscoUpdate = { view: () => ({ devices: [{ id: 'cd1', name: 'core-sw1', ostype: 'iosxe', version: '17.6.4', status: 'behind', why: '17.6.4 -> target 17.9.5', target: '17.9.5', advisories: [{ id: 'cisco-sa-syn' }], worst: 'High', overdue: 1, plan: null }] }) };
  e.app.store.collection('vulnscan_findings').put({ id: 'f1', host: '10.9.0.1', hostname: 'FW-EDGE', name: 'FortiOS synthetic flaw', severity: 'critical', score: 9.8, cves: [], status: 'open', solution_type: 'VendorFix', first_seen: new Date(T0 - 40 * D).toISOString() });
  e.app.store.collection('vulnscan_findings').put({ id: 'f2', host: '10.9.0.1', hostname: 'FW-EDGE', name: 'Weak config (synthetic)', severity: 'high', score: 7, cves: [], status: 'open', solution_type: 'Mitigation', first_seen: new Date(T0 - 90 * D).toISOString() });
  e.app.store.collection('db_inventory').put({ id: 'db1', engine: 'oracle', ip: '10.9.0.30', host: 'ora-prd', server: { version: '19.18.0.0.0', instance: 'CLAIMS' }, at: new Date(T0 - D).toISOString() });
  e.app.store.collection('db_inventory').put({ id: 'db2', engine: 'mssql', ip: '10.9.0.31', host: 'sql-prd', server: { version: '15.0.4385.2' }, at: new Date(T0 - D).toISOString() });
  return { e, clock };
}
const rq = (e, m, p, who, b) => e.req(m, p, Object.assign({ body: b }, who));
const it = (v, key) => v.items.find((i) => i.key === key);
const acts = (e) => e.app.store.auditTail(80).map((a) => a.action);

test('release compare and asset classes', () => {
  assert.equal(cmpVer('9.4.2', '9.10.1'), -1); assert.equal(cmpVer('15.0.4385.2', '15.0.4375'), 1); assert.equal(cmpVer('7.4.5', '7.4.5'), 0); assert.equal(cmpVer('19.18.0.0.0', '19.24'), -1);
  assert.equal(classOf({ type: 'laptop' }), 'desktop'); assert.equal(classOf({ type: 'network', vendor: 'Cisco', os: 'IOS-XE' }), 'network'); assert.equal(classOf({ type: 'server', vendor: 'Fortinet', os: 'FortiOS' }), 'firewall');
  assert.equal(classOf({ type: 'printer' }), null);
});

test('one view over every class: worst source wins, not measured is never current, priority itemised, coverage', async (t) => {
  const { e } = await setup(t);
  let v = (await rq(e, 'GET', '/patching', VW)).json;
  assert.equal(v.items.length, 11, '9 assets + 2 databases; the printer is not patched here');
  assert.equal(it(v, 'asset:a-win1').status, 'behind'); assert.match(it(v, 'asset:a-win1').signals.find((s) => s.source === 'Update Studio').text, /2 critical patch/);
  assert.equal(it(v, 'asset:a-sol').status, 'not_measured'); assert.match(it(v, 'asset:a-sol').reason, /Endpoint Central|agent|hypervisor/);
  assert.equal(it(v, 'asset:a-pc1').status, 'behind'); assert.equal(it(v, 'asset:a-pc2').status, 'current');
  assert.equal(it(v, 'asset:a-pc3').status, 'eol', 'Windows 7 is end of life whatever the agent says'); assert.ok(it(v, 'asset:a-pc3').signals.some((s) => s.source === 'Endpoint Central' && /stale/.test(s.text)));
  assert.equal(it(v, 'asset:a-sw1').status, 'overdue'); assert.match(it(v, 'asset:a-sw1').signals[0].text, /PSIRT advisory deadline/);
  assert.equal(it(v, 'asset:a-sw2').status, 'not_measured', 'Aruba with no baseline'); assert.equal(it(v, 'asset:a-fw2').status, 'not_measured');
  const fw = it(v, 'asset:a-fw1'); assert.equal(fw.status, 'overdue', 'a vendor-fix finding past the critical SLA');
  assert.match(fw.signals.find((s) => s.source === 'vulnerability scanner').text, /1 finding\(s\) past the critical SLA \(15 days\) - 1 open with a vendor fix/, 'the mitigation-only finding is not a patch');
  assert.equal(v.items[0].key, 'asset:a-fw1', 'critical + production + overdue ranks first');
  assert.ok(fw.points.some((p) => p.text === 'criticality critical' && p.points === 30) && fw.points.some((p) => p.text === 'production'));
  assert.equal(it(v, 'db:db1').status, 'not_measured', 'a database with no baseline is not measured');
  const net = v.classes.find((c) => c.class === 'network'); assert.deepEqual([net.total, net.measured, net.coverage, net.overdue], [2, 1, 50, 1]);
  assert.equal(v.summary.pct, Math.round(v.summary.current / v.summary.measured * 100)); assert.ok(v.summary.not_measured >= 4);
  assert.equal(v.can_act, false); assert.equal(v.can_admin, false);
  // baselines measure firewalls, switches and databases
  assert.equal((await rq(e, 'POST', '/patching/policy', OP, { baselines: [] })).status, 403, 'only an administrator sets the policy');
  let r = await rq(e, 'POST', '/patching/policy', ADM, { baselines: [{ class: 'firewall', platform: 'FortiGate', target: '7.4.5', minimum: '7.2.9' }, { class: 'database', platform: 'oracle', target: '19.24' }, { class: 'network', platform: 'aruba', target: '16.10.0011' }, { class: 'database', platform: 'mssql', target: '15.0.4375' }], sla: { critical: 14 } });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  v = (await rq(e, 'GET', '/patching', VW)).json;
  assert.equal(it(v, 'asset:a-fw2').status, 'current'); assert.ok(it(v, 'asset:a-fw1').signals.some((s) => /below the minimum 7\.2\.9/.test(s.text)));
  assert.equal(it(v, 'db:db1').status, 'behind'); assert.match(it(v, 'db:db1').signals[0].text, /19\.18\.0\.0\.0 is behind the baseline 19\.24/);
  assert.equal(it(v, 'db:db2').status, 'current'); assert.equal(it(v, 'asset:a-sw2').status, 'current');
  assert.ok(acts(e).includes('patching.policy'));
  // validation names the field
  for (const [b, re] of [[{ baselines: [{ class: 'toaster', platform: 'x', target: '1' }] }, /class must be one of/], [{ baselines: [{ class: 'firewall', platform: 'fortigate', target: 'latest' }] }, /target is not a release/],
    [{ baselines: [{ class: 'firewall', platform: 'fortigate', target: '7.2', minimum: '7.4' }] }, /minimum must not be newer/], [{ sla: { critical: 60, high: 30 } }, /critical <= high/], [{ sla: { urgent: 3 } }, /not a severity/]]) {
    r = await rq(e, 'POST', '/patching/policy', ADM, b); assert.equal(r.status, 400); assert.match(r.json.error, re);
  }
});

test('exceptions: requested by an operator, decided by a different person, end on their date; audited', async (t) => {
  const { e, clock } = await setup(t);
  const until = new Date(T0 + 30 * D).toISOString().slice(0, 10);
  assert.equal((await rq(e, 'POST', '/patching/exceptions', VW, { key: 'asset:a-sol', reason: 'vendor certification pending', compensating: 'isolated VLAN', until })).status, 403);
  let r = await rq(e, 'POST', '/patching/exceptions', OP, { key: 'asset:a-sol', reason: 'short', compensating: 'isolated VLAN, no internet', until }); assert.equal(r.status, 400); assert.match(r.json.error, /reason/);
  r = await rq(e, 'POST', '/patching/exceptions', OP, { key: 'asset:a-sol', reason: 'core insurance vendor has not certified the patch', compensating: 'isolated VLAN, no internet', until: new Date(T0 + 200 * D).toISOString().slice(0, 10) }); assert.equal(r.status, 400); assert.match(r.json.error, /at most 180 days/);
  r = await rq(e, 'POST', '/patching/exceptions', OP, { key: 'asset:nope', reason: 'core insurance vendor has not certified the patch', compensating: 'isolated VLAN, no internet', until }); assert.equal(r.status, 404);
  r = await rq(e, 'POST', '/patching/exceptions', OP, { key: 'asset:a-sol', reason: 'core insurance vendor has not certified the patch', compensating: 'isolated VLAN, no internet', until, state: 'approved' });
  assert.equal(r.status, 200, JSON.stringify(r.json)); const id = r.json.id; assert.equal(r.json.state, 'pending', 'an undeclared field cannot approve it');
  assert.equal((await rq(e, 'POST', '/patching/exceptions', OP, { key: 'asset:a-sol', reason: 'core insurance vendor has not certified the patch', compensating: 'isolated VLAN, no internet', until })).status, 409);
  assert.equal((await rq(e, 'POST', '/patching/exceptions/' + id + '/decide', OP, { decision: 'approved' })).status, 403, 'an operator does not decide');
  const self = { user: 'nora.syn', role: 'admin' };
  r = await rq(e, 'POST', '/patching/exceptions/' + id + '/decide', self, { decision: 'approved' }); assert.equal(r.status, 403); assert.match(r.json.error, /requested the exception cannot decide/);
  r = await rq(e, 'POST', '/patching/exceptions/' + id + '/decide', { user: 'svc-patch', role: 'admin' }, { decision: 'approved' }); assert.equal(r.status, 403);
  r = await rq(e, 'POST', '/patching/exceptions/' + id + '/decide', ADM2, { decision: 'rejected' }); assert.equal(r.status, 400); assert.match(r.json.error, /comment is required/);
  r = await rq(e, 'POST', '/patching/exceptions/' + id + '/decide', ADM2, { decision: 'approved', comment: 'until the vendor certifies' }); assert.equal(r.status, 200); assert.equal(r.json.decided_by, 'adam.syn');
  let v = (await rq(e, 'GET', '/patching', VW)).json, s = it(v, 'asset:a-sol');
  assert.equal(s.exception.id, id); assert.equal(s.priority, 0); assert.equal(v.summary.excepted, 1);
  clock.t = T0 + 32 * D; v = (await rq(e, 'GET', '/patching', VW)).json; s = it(v, 'asset:a-sol');
  assert.equal(s.exception, null, 'an exception ends on its date - nothing renews silently'); assert.ok(v.exceptions.find((x) => x.id === id).expired);
  r = await rq(e, 'POST', '/patching/exceptions', OP, { key: 'asset:a-win1', reason: 'patch breaks the claims portal', compensating: 'WAF virtual patch in front', until: new Date(clock.t + 10 * D).toISOString().slice(0, 10) });
  assert.equal((await rq(e, 'POST', '/patching/exceptions/' + r.json.id + '/revoke', ADM, {})).status, 400);
  assert.equal((await rq(e, 'POST', '/patching/exceptions/' + r.json.id + '/revoke', ADM, { reason: 'portal fixed by the vendor' })).json.state, 'revoked');
  assert.equal((await rq(e, 'POST', '/patching/exceptions/' + encodeURIComponent('bad$id') + '/decide', ADM2, { decision: 'approved' })).status, 400);
  const a = acts(e); for (const k of ['patching.exception.request', 'patching.exception.approved', 'patching.exception.revoke']) assert.ok(a.includes(k), k);
  const rec = e.app.store.auditTail(80).find((x) => x.action === 'patching.exception.approved'); assert.equal(rec.by, 'adam.syn'); assert.equal(rec.role, 'admin');
});

// ---------- H3C switches, FortiGates and H3C wireless from the SIEM's patch feed (SYNTHETIC devices)
const PH = require('../engine/patch-hub');
function feed(o = {}) {
  return { at: new Date(T0).toISOString(),
    switches: { state: 'live', targets: { 'S5130S-28S-EI': 'R6343P05' }, items: [
      { id: 'sw-core', name: 'CORE-SW1', ip: '10.9.1.2', site: 'Head Office', model: 'S5130S-28S-EI', version: '7.1.070, Release 6343P03', release: 'R6343P03', target: 'R6343P05', behind: true, can_read: true, plan: { id: 'H3FW-000002', status: 'approved', target: 'R6343P05', window: '2026-11-20T22:00' } },
      { id: 'sw-acc', name: 'ACC-SW2', ip: '10.9.1.3', site: 'Head Office', model: 'S5130S-28S-EI', version: '7.1.070, Release 6343P05', release: 'R6343P05', target: 'R6343P05', behind: false, can_read: true, plan: null },
      { id: 'sw-new', name: 'SITE-SW7', ip: '10.9.7.2', site: 'Project sites', model: 'S5120V3-28P', version: '', release: null, target: null, behind: false, can_read: false, plan: null },
      { id: 'sw-old', name: 'STORE-SW1', ip: '10.9.8.2', site: 'Data Centre', model: 'S5560X-30C', version: '7.1.070, Release 6555', release: 'R6555', target: null, behind: false, can_read: true, plan: null }] },
    fortigates: { state: 'live', items: [
      { id: 'FG200F', name: 'FGT-HQ' + (o.xss || ''), model: 'FortiGate-200F', firmware: '7.2.8', via: 'fortimanager', conn: 'up', site: 'Head Office', ip: '10.9.0.1', target: '7.2.10', offered_branch: '7.2.11', licences: [{ name: 'antivirus', expires: new Date(T0 - 5 * D).toISOString().slice(0, 10) }, { name: 'forticare', expires: new Date(T0 + 20 * D).toISOString().slice(0, 10) }], error: '', cert_error: false, plan: { id: 'FMC-7', status: 'proposed', target: '7.2.10' } },
      { id: 'direct:FGT-BR2', name: 'FGT-BR2', model: '', firmware: '', via: 'direct', conn: 'down', site: 'Project sites', ip: 'br2.example.invalid', target: null, licences: [], error: 'device certificate does not match the pinned fingerprint', cert_error: true, plan: null },
      { id: 'lan:fw-dc', name: 'FGT-DC', model: 'FortiGate-60F', firmware: 'v7.4.4', via: 'lan', conn: 'up', site: 'Data Centre', ip: '10.9.2.1', target: null, licences: [], error: '', cert_error: false, plan: null }],
      advisories: { connected: false, why: 'FortiGuard PSIRT advisory feed not connected - the target per model and the administrator\'s baseline / minimum per FortiOS train stand in' } },
    wireless: { state: 'live', verified: false, note: 'parser not yet verified against a real WX2880X',
      controllers: [{ id: 'wx-syn', name: 'WX2880X-SYN', ip: '10.9.3.2', site: 'Head Office', ssh: true, hostkey: true, model: 'WX2880X', version: 'R5447P03', parsed: true, note: '', error: '' }],
      aps: [{ name: 'AP-01', controller: 'wx-syn', model: 'WA6320', state: 'up', version: 'R2448P02' }, { name: 'AP-02', controller: 'wx-syn', model: 'WA6320', state: 'up', version: 'R2448P01' }, { name: 'AP-03', controller: 'wx-syn', model: 'WA6338', state: 'down', version: '' }],
      ap_versions: { parsed: true, rows: 2, note: '' } } };
}
async function setupFeed(t, o = {}) {
  const e = await startApp({ noAi: true }); t.after(() => e.close());
  const clock = { t: T0 }, calls = [];
  // the FortiGate HQ firewall and the core switch are in the register; the rest only in the SIEM
  e.app.store.collection('assets').put({ id: 'a-fgt', status: 'in_use', name: 'FGT-HQ', type: 'firewall', vendor: 'Fortinet', criticality: 'critical', environment: 'production' });
  e.app.store.collection('assets').put({ id: 'a-core', status: 'in_use', name: 'core-sw1.safari.local', type: 'switch', vendor: 'H3C', criticality: 'high' });
  e.app.store.collection('assets').put({ id: 'a-cis', status: 'in_use', name: 'cis-sw1', type: 'switch', vendor: 'Cisco', os: 'IOS-XE 17.6.4' });
  const siem = o.siem || (async (m, p) => { calls.push(p); return { status: 200, json: feed(o) }; });
  registerDuty(e.app.srv, e.app, { noTimer: true, now: () => clock.t, usHosts: () => [], usEc: () => ({ computers: [], patches: [] }), patchSiem: siem, patchPagesOff: o.pagesOff || ['cisco-update', 'cisco-network'] });
  return { e, clock, calls, S: e.app.addons.patchHub };
}

test('SIEM sources: H3C switches against the target per model with the plan, FortiGates (target, FortiGuard offer, licences, certificate error), the wireless class', async (t) => {
  const { e, calls } = await setupFeed(t);
  const v = (await rq(e, 'GET', '/patching', VW)).json;
  assert.deepEqual(calls, ['/netops/patch-feed']); assert.equal(v.feed.state, 'live');
  assert.ok(v.sources.find((x) => x.id === 'siem_switches').measures >= 2 && v.sources.find((x) => x.id === 'siem_switches').state === 'live', 'per-source coverage');
  assert.ok(!v.sources.some((x) => x.id === 'cisco'), 'no source row for a page the organisation switched off');
  // H3C switches
  const core = it(v, 'asset:a-core'); assert.equal(core.class, 'network'); assert.equal(core.status, 'behind'); assert.equal(core.version, 'R6343P03');
  assert.match(core.signals.find((s) => s.source === 'H3C Switch Manager').text, /R6343P03 is behind the target R6343P05/); assert.equal(core.plan.id, 'H3FW-000002');
  assert.equal(core.page, 'h3c-switches.html#sw-core', 'the switch opens on H3C Switch Manager');
  assert.equal(it(v, 'siem:h3c:sw-acc').status, 'current');
  const nr = it(v, 'siem:h3c:sw-new'); assert.equal(nr.status, 'not_measured'); assert.match(nr.signals[0].text, /no read-only SSH login/);
  const nt = it(v, 'siem:h3c:sw-old'); assert.equal(nt.status, 'not_measured', 'no target and no baseline: not measured'); assert.ok(nt.signals.some((s) => /no target release set for S5560X-30C/.test(s.text)));
  // FortiGates
  const hq = it(v, 'asset:a-fgt'); assert.equal(hq.status, 'behind'); assert.equal(hq.train, 'fortigate 7.2');
  assert.ok(hq.signals.some((s) => s.source === 'FortiManager target' && /7\.2\.8 is behind the target 7\.2\.10/.test(s.text)));
  assert.ok(hq.signals.some((s) => s.source === 'FortiGuard' && /7\.2\.11 is offered for the 7\.2 branch/.test(s.text)));
  assert.ok(hq.signals.some((s) => s.source === 'FortiGuard licence' && /antivirus expired 5 day/.test(s.text)));
  assert.ok(hq.signals.some((s) => /forticare expires in 20 day/.test(s.text) && s.state === null), 'a licence due soon is said, not counted as behind');
  assert.equal(hq.plan.id, 'FMC-7'); assert.equal(hq.page, 'fortigate-admin.html#FGT-HQ');
  const br = it(v, 'siem:fgt:direct:FGT-BR2'); assert.equal(br.status, 'not_measured');
  assert.match(br.reason, /^not measured: device certificate does not match the pinned fingerprint - Re-pin certificate/);
  const dc = it(v, 'siem:fgt:lan:fw-dc'); assert.equal(dc.version, '7.4.4'); assert.equal(dc.status, 'not_measured', 'no target, no offer read, no baseline');
  assert.match(v.notes.fortiguard_psirt, /advisory feed not connected/);
  // the wireless class
  const wl = v.classes.find((c) => c.class === 'wireless'); assert.equal(wl.total, 4); assert.equal(wl.page, 'h3c-wireless.html');
  assert.equal(it(v, 'siem:wlc:wx-syn').status, 'not_measured', 'version read, no baseline set yet');
  assert.match(it(v, 'siem:ap:wx-syn_AP-03'.replace('_', ':')).signals[0].text, /AP software version not read.*not yet verified/);
  assert.match(v.notes.wireless_parser, /not yet verified/);
  // baselines measure the wireless class and the FortiOS train; a train baseline wins over the platform one
  let r = await rq(e, 'POST', '/patching/policy', ADM, { baselines: [{ class: 'wireless', platform: 'h3c wx2880x', target: 'R5447P03' }, { class: 'wireless', platform: 'h3c wa6320', target: 'R2448P02' },
    { class: 'firewall', platform: 'fortigate 7.4', target: '7.4.5', minimum: '7.4.3' }, { class: 'firewall', platform: 'fortigate', target: '7.6.1' }, { class: 'network', platform: 'h3c s5560x-30c', target: 'R6555P01' }] });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const v2 = (await rq(e, 'GET', '/patching', VW)).json;
  assert.equal(it(v2, 'siem:wlc:wx-syn').status, 'current'); assert.equal(it(v2, 'siem:ap:wx-syn:AP-01').status, 'current'); assert.equal(it(v2, 'siem:ap:wx-syn:AP-02').status, 'behind');
  assert.match(it(v2, 'siem:fgt:lan:fw-dc').signals.find((s) => s.source === 'baseline').text, /7\.4\.4 is behind the baseline 7\.4\.5 for fortigate 7\.4/);
  assert.equal(it(v2, 'siem:h3c:sw-old').status, 'behind', 'a switch with no target on H3C Switch Manager is measured by the baseline');
  assert.ok(e.app.store.auditTail(20).some((a) => a.action === 'patching.policy' && JSON.stringify(a.detail).includes('wireless/h3c wx2880x R5447P03')));
  r = await rq(e, 'POST', '/patching/policy', ADM, { baselines: [{ class: 'wireless', platform: 'h3c <wa>', target: 'R1' }] }); assert.equal(r.status, 400); assert.match(r.json.error, /baselines\[0\]\.platform/);
  // an exception on a SIEM-only device
  r = await rq(e, 'POST', '/patching/exceptions', OP, { key: 'siem:ap:wx-syn:AP-02', reason: 'AP image comes with the next controller upgrade', compensating: 'guest SSID isolated on its own VLAN', until: new Date(T0 + 20 * D).toISOString().slice(0, 10) });
  assert.equal(r.status, 200, JSON.stringify(r.json)); assert.equal(r.json.class, 'wireless');
});

test('brand-aware links: never a page the organisation switched off; the class lists the pages of the vendors it has', async (t) => {
  const { e } = await setupFeed(t, { pagesOff: ['cisco-update', 'fortigate-admin', 'h3c-wireless'] });
  const v = (await rq(e, 'GET', '/patching', VW)).json, off = /cisco-update|fortigate-admin|h3c-wireless/;
  for (const i of v.items) assert.ok(!off.test(String(i.page)), i.name + ' links to ' + i.page);
  for (const c of v.classes) { assert.ok(!off.test(String(c.page))); for (const l of c.links) assert.ok(!off.test(l.page)); }
  assert.equal(it(v, 'asset:a-cis').page, 'lifecycle.html', 'Cisco with Cisco Update Manager off: End of life');
  assert.equal(it(v, 'asset:a-fgt').page, 'fortigate-fleet.html', 'FortiGate Administration off: the fleet page');
  assert.equal(it(v, 'siem:wlc:wx-syn').page, 'lifecycle.html');
  assert.deepEqual(v.classes.find((c) => c.class === 'network').links.map((l) => l.page), ['h3c-switches.html', 'lifecycle.html']);
  assert.ok(!v.notes.cisco, 'no "not installed" note for a page the organisation switched off');
});

test('the SIEM unavailable: H3C, FortiGate and wireless assets are "not measured" with why; a SIEM without the feed says to update', async (t) => {
  let { e } = await setupFeed(t, { siem: async () => { throw new Error('connect ECONNREFUSED 127.0.0.1:9120'); } });
  let v = (await rq(e, 'GET', '/patching', VW)).json;
  assert.equal(v.feed.state, 'unavailable'); assert.match(v.notes.siem, /ECONNREFUSED/);
  assert.equal(it(v, 'asset:a-fgt').status, 'not_measured'); assert.match(it(v, 'asset:a-fgt').signals.find((s) => s.source === 'SIEM').text, /not measured: the SIEM did not answer/);
  assert.equal(it(v, 'asset:a-core').status, 'not_measured'); assert.ok(!v.items.some((i) => /^siem:/.test(i.key)), 'nothing invented for devices only the SIEM knows');
  const fsrc = v.sources.find((x) => x.id === 'siem_fortigates'); assert.equal(fsrc.state, 'not_connected'); assert.match(fsrc.why, /ECONNREFUSED/); assert.match(fsrc.connect, /Integration Hub/);
  ({ e } = await setupFeed(t, { siem: async () => ({ status: 404, json: { error: 'no route' } }) }));
  v = (await rq(e, 'GET', '/patching', VW)).json; assert.match(v.feed.why, /does not have the patch feed yet - run the platform update/);
  ({ e } = await setupFeed(t, { siem: () => new Promise(() => {}) }));   // never answers: the time limit
  const t0 = Date.now(); v = (await rq(e, 'GET', '/patching', VW)).json; assert.ok(Date.now() - t0 < 13000); assert.match(v.feed.why, /no answer within 10 s/);
});

test('ML: velocity and forecast with the 14-day minimum, the band, a flat class; outliers by robust z; days behind and days a fix is known from the platform\'s history', async (t) => {
  const day = (k) => new Date(T0 - (30 - k) * D).toISOString().slice(0, 10);
  const lin = Array.from({ length: 30 }, (_, k) => ({ date: day(k), pct: 40 + k + (k % 3 === 0 ? 0.6 : -0.3), current: 4 + k }));
  assert.equal(PH.velocity(lin.slice(0, 13), T0).enough, false); assert.match(PH.velocity(lin.slice(0, 13), T0).why, /needs 14 days .*\(13 so far\)/);
  const f = PH.velocity(lin, T0); assert.ok(f.enough); assert.ok(Math.abs(f.slope_pct_per_week - 7) < 0.3, 'about 1 point a day');
  assert.ok(f.eta && f.eta_early && f.eta_late && f.eta_early <= f.eta && f.eta <= f.eta_late, 'the band surrounds the forecast');
  assert.ok(f.series.length > 2 && f.series.every((p) => p.lo <= p.pct && p.pct <= p.hi));
  const flat = PH.velocity(Array.from({ length: 20 }, (_, k) => ({ date: day(k), pct: 55 })), T0); assert.equal(flat.eta, null); assert.match(flat.why, /not moving toward 100 %/);
  assert.equal(PH.velocity(Array.from({ length: 15 }, (_, k) => ({ date: day(k), pct: 100 })), T0).reached, true);
  const o = PH.outliers([3, 4, 5, 5, 6, 7, 8, 240]); assert.ok(o.flag(240) && !o.flag(8)); assert.ok(o.z(240) > 3);
  assert.equal(PH.outliers([1, 2, 3]).enough, false);
  // the hub's own history: track() records when each asset fell behind and the day's counts; days behind follow the clock
  const { e, clock, S } = await setupFeed(t);
  await S.track();
  assert.ok(e.app.store.collection('patch_seen').get('asset:a-core').behind_since); assert.ok(e.app.store.collection('patch_seen').get('asset:a-core').fix_since);
  assert.ok(e.app.store.collection('patch_hub_snaps').all().length === 1, 'one snapshot a day');
  clock.t = T0 + 40 * D;
  const v = (await rq(e, 'GET', '/patching', VW)).json, core = it(v, 'asset:a-core');
  assert.equal(core.days_behind, 40); assert.equal(core.fix_days, 40); assert.match(core.fix_from, /R6343P05/);
  assert.ok(core.points.some((p) => p.text === 'behind for 40 days' && p.points === 5));
  assert.equal(v.ml.velocity.network.enough, false, 'one day of history: no forecast'); assert.match(v.ml.velocity.all.why, /needs 14 days/);
  assert.equal(v.classes.find((c) => c.class === 'network').age.median, 40);
  assert.equal(it(v, 'siem:h3c:sw-acc').days_behind, null, 'a current asset has no days behind');
});

test('Ask about patching: operators and administrators only, a person, the question validated; viewers refused', async (t) => {
  const { e } = await setupFeed(t);
  let r = await rq(e, 'POST', '/patching/ask', VW, { question: 'what should we patch first?' }); assert.equal(r.status, 403);
  r = await rq(e, 'POST', '/patching/ask', OP, { question: 'hi' }); assert.equal(r.status, 400); assert.match(r.json.error, /question/);
  r = await rq(e, 'POST', '/patching/ask', OP, { question: 'what should we patch first?' }); assert.equal(r.status, 424, 'no AI configured: said, not faked');
  assert.deepEqual(e.app.addons.patchHub.TOOLS.map((x) => x.name), ['patch_summary', 'patch_assets']);
});
