// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// UEBA (engine/ueba): baselines from history, detectors on a new window, risk scoring, analyst review (benign tunes the
// entity + detector, confirm raises the weight), and the API routes (engine/ueba/api.js) with their roles and audit records.
// Before this file UEBA was only touched by sql-alias.test.js. SYNTHETIC events only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const { createState } = require('../engine/soc/state');
const { createUeba } = require('../engine/ueba/index');
const uebaRoutes = require('../engine/ueba/api');
const { fakeApi, tmpDir, quietLog } = require('./soc-fakes');

const DAY = 864e5, H = 36e5;
function world() {
  const dir = tmpDir(), state = createState({ dir, log: quietLog });
  const ueba = createUeba({ state, ch: null, alerts: null, config: {}, settings: {}, log: quietLog });
  const t = Date.now(), hist = [];
  // 20 days of ordinary working-hours logons by alice on her own PC
  for (let d = 20; d >= 1; d--) for (let i = 0; i < 20; i++) hist.push({ ts: t - d * DAY + (10 + (i % 6)) * H, user: 'alice', host: 'pc-1', src_ip: '10.0.0.5', category: 'authentication', action: 'logon', outcome: 'success', src_type: 'windows', fields: { logon_type: '2' } });
  ueba.rebuildFromEvents(hist, t - H);
  // the new window: a burst of failures across many servers from another subnet, then a success, then a group change
  const win = [];
  for (let i = 0; i < 30; i++) win.push({ ts: t - 600e3 + i * 1000, user: 'alice', host: 'srv-' + i, src_ip: '10.9.9.9', category: 'authentication', action: 'logon', outcome: i < 25 ? 'failure' : 'success', src_type: 'windows', fields: { logon_type: '3' } });
  win.push({ ts: t - 300e3, user: 'alice', host: 'dc-1', src_ip: '10.9.9.9', category: 'iam', action: 'group-member-added', outcome: 'success', src_type: 'windows', fields: {} });
  ueba.detectFromEvents(win, t);
  const api = fakeApi({ realRanks: true }); uebaRoutes.register(api, { ueba, state, log: quietLog });
  return { ueba, api, cleanup: () => { try { ueba.stop(); } catch (e) { /* timers may not exist without ClickHouse */ } fs.rmSync(dir, { recursive: true, force: true }); } };
}

test('detectors raise explained findings against the learned baseline, and the entity is scored with its contributions', () => {
  const w = world(); try {
    const F = w.ueba.findings({ entity_id: 'user:alice', limit: 100 }).items, det = new Set(F.map((f) => f.detector));
    for (const d of ['brute_force_then_success', 'lateral_movement', 'privilege_escalation', 'first_seen_subnet']) assert.ok(det.has(d), d + ' raised');
    assert.ok(F.every((f) => f.explanation && f.status === 'open'), 'every finding is explained');
    const e = w.ueba.entity('user:alice');
    assert.equal(e.entity.state, 'established', '20 days of history = established baseline');
    assert.equal(e.risk.tier, 'critical'); assert.ok(e.risk.contributions.length > 0, 'the score is itemised');
    assert.ok(e.features.some((x) => x.feature === 'hosts' && x.observed.new.length > 0), 'new hosts compared with the baseline');
  } finally { w.cleanup(); }
});

test('review: benign tunes that entity + detector and lowers the score; confirm keeps it; roles and audit', async () => {
  const w = world(); try {
    const before = w.ueba.entity('user:alice').risk.score;
    const priv = w.ueba.findings({ entity_id: 'user:alice', detector: 'privilege_escalation' }).items[0];
    let r = await w.api.call('POST', '/api/soc/ueba/findings/' + priv.id + '/benign', { role: 'viewer', body: {} }); assert.equal(r.status, 403, 'a viewer cannot review');
    for (const u of ['/api/soc/ueba/entities', '/api/soc/ueba/findings', '/api/soc/ueba/entities/user:alice']) assert.equal((await w.api.call('GET', u, { role: 'viewer', user: 'vera.syn' })).status, 403, 'per-person risk is for analysts (PDPL): ' + u);
    assert.equal((await w.api.call('GET', '/api/soc/ueba/summary', { role: 'viewer', user: 'vera.syn' })).status, 200, 'the totals stay open');
    r = await w.api.call('POST', '/api/soc/ueba/findings/' + priv.id + '/benign', { role: 'operator', user: 'nora.syn', body: { note: 'planned change CHG-1 (synthetic)' } }); assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.finding.status, 'benign-proposed', 'four-eyes: the first mark is a proposal, nothing tuned yet'); assert.equal(w.ueba.listTuning().length, 0);
    assert.equal((await w.api.call('POST', '/api/soc/ueba/findings/' + priv.id + '/benign', { role: 'operator', user: 'NORA.SYN', body: {} })).status, 403, 'the proposer does not confirm it (any case)');
    assert.equal((await w.api.call('POST', '/api/soc/ueba/findings/' + priv.id + '/benign', { role: 'admin', user: 'ai:desk', body: {} })).status, 403, 'a service / AI identity does not');
    assert.equal((await w.api.call('POST', '/api/soc/ueba/findings/' + priv.id + '/benign', { role: 'operator', user: 'alice', body: {} })).status, 403, 'nobody reviews a finding about their own account');
    r = await w.api.call('POST', '/api/soc/ueba/findings/' + priv.id + '/benign', { role: 'operator', user: 'omar.syn', body: {} }); assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.finding.status, 'benign'); assert.equal(r.body.tuning.detector, 'privilege_escalation'); assert.equal(r.body.tuning.proposed_by, 'nora.syn');
    assert.ok(w.ueba.entity('user:alice').risk.score <= before, 'benign does not raise the score');
    const bf = w.ueba.findings({ entity_id: 'user:alice', detector: 'brute_force_then_success' }).items[0];
    r = await w.api.call('POST', '/api/soc/ueba/findings/' + bf.id + '/confirm', { role: 'operator', user: 'nora.syn', body: {} }); assert.equal(r.body.finding.status, 'confirmed');
    assert.equal((await w.api.call('POST', '/api/soc/ueba/findings/nope/confirm', { role: 'operator', body: {} })).status, 404);
    assert.ok(w.api.audits.some((a) => a.action === 'ueba.finding.benign_proposed' && a.user === 'nora.syn') && w.api.audits.some((a) => a.action === 'ueba.finding.benign' && a.user === 'omar.syn') && w.api.audits.some((a) => a.action === 'ueba.finding.confirm'));
    assert.equal((await w.api.call('GET', '/api/soc/ueba/settings', { role: 'operator' })).status, 403, 'settings are admin-only');
    assert.equal((await w.api.call('GET', '/api/soc/ueba/summary', { role: 'viewer' })).status, 200);
  } finally { w.cleanup(); }
});


// from the performance audit: the detector window was read with LIMIT / OFFSET (each page re-reading and re-sorting all before
// it), and the 30-day baseline ran at every restart with the default 30 s limit. Keyset paging; a long limit enforced by
// ClickHouse too; the startup run skipped when a baseline was built in the last 20 h.
test('UEBA: the detector window is read page after page by (ts, id); the baseline has its own long limit and is not redone at start', async () => {
  const dir = tmpDir(), state = createState({ dir, log: quietLog }), t0 = Date.now(), N = 12000, calls = [];
  const rows = Array.from({ length: N }, (_, i) => ({ ts: t0 - 3000000 + i, id: 'ev-' + String(i).padStart(6, '0'), src_type: 'windows', host: 'pc-syn', user: 'nora.syn', action: 'logon', outcome: 'success', tags: [], fields: {} }));
  const ch = { database: 'siem', query: async (q, p, o) => {
    calls.push({ q, p, o });
    if (/LIMIT \{limit:UInt32\}/.test(q)) { const at = p.after_ts.value, aid = p.after_id.value, atMs = Date.parse(String(at).replace(' ', 'T') + 'Z');
      return rows.filter((r) => r.ts > atMs || (r.ts === atMs && r.id > aid)).slice(0, p.limit.value); }
    return [];
  } };
  const ueba = createUeba({ state, ch, alerts: null, config: {}, settings: {}, log: quietLog });
  await ueba.runDetectors(t0);
  const pages = calls.filter((c) => /LIMIT \{limit:UInt32\}/.test(c.q));
  assert.equal(pages.length, 3, '12,000 events in pages of 5,000: 3 reads'); assert.ok(pages.every((c) => !c.p.offset && !/OFFSET/.test(c.q)), 'no OFFSET');
  assert.equal(pages[1].p.after_id.value, 'ev-004999', 'the second page starts after the last (ts, id) of the first');
  calls.length = 0; const r = await ueba.runBaselines(t0);
  const b = calls.filter((c) => /UNION|GROUP BY/.test(c.q) || c.o);
  assert.ok(calls.length >= 2 && calls.every((c) => c.o && c.o.timeout_ms >= 600000 && c.o.settings && c.o.settings.max_execution_time >= 500), 'the baseline queries have their own long limit, enforced by ClickHouse: ' + JSON.stringify(calls.map((c) => c.o)));
  assert.ok(!r.skipped, 'the first run of this engine built it');
  const ueba2 = createUeba({ state, ch, alerts: null, config: {}, settings: {}, log: quietLog });   // a restart
  calls.length = 0; const r2 = await ueba2.runBaselines(t0 + 3600000);
  assert.equal(r2.skipped, 'recent', 'built an hour ago: the startup run is skipped'); assert.equal(calls.length, 0);
  const r3 = await ueba2.runBaselines(t0 + 3600000 + 1000); assert.ok(!r3.skipped, 'the scheduled run after that builds it'); void b;
  fs.rmSync(dir, { recursive: true, force: true });
});
