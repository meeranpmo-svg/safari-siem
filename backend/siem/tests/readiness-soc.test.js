// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// AI engineer readiness - the SOC entry (duty/readiness.js): the path from a log to a person in the IT team, each link checked
// from the engine's own state: logs arriving, detection rules loaded, alerts raised, the AI analyst (key, automatic triage),
// SOAR, named SOC response approvers, the SMTP relay that carries alert e-mail, after-hours paging. Each missing link says how
// to fix it; a module that throws reads as "could not be read", never as a crash. Read only. Synthetic data.
const test = require('node:test');
const assert = require('node:assert/strict');
const { readiness } = require('../engine/duty/readiness');

const NOW = Date.now();
const stateWith = (scopes) => ({ collection: (n) => ({ get: (k) => (n === 'approvers' && k === 'map' && scopes ? { scopes } : null) }) });

function deps(o = {}) {
  return Object.assign({
    tracker: { summary: () => [{ src_id: 'fw-syn', last_seen: NOW - 120000 }] },
    detector: { rules: () => [{ id: 'R1' }, { id: 'R2' }] },
    alerts: { list: () => ({ items: [{ id: 'ALR-1', created: NOW - 3600000 }, { id: 'ALR-0', created: NOW - 3 * 86400000 }] }) },
    analyst: { status: () => ({ enabled: true, model: 'synthetic-model' }), settings: () => ({ auto: true, min_severity: 3, max_per_hour: 6 }) },
    soar: { cfg: () => ({ auto: false, playbooks: { 'pb-a': { mode: 'propose' }, 'pb-b': { mode: 'off' } } }) },
    state: stateWith({ 'eng:soc': ['anna.syn', 'badr.syn'] }),
    reportSchedules: { mailProblems: () => [] },
    afterHoursMode: { config: () => ({ enabled: true }) },
  }, o);
}
const socOf = async (d) => (await readiness(d, null)).engineers.find((e) => e.id === 'soc');
const byName = (e, n) => e.checks.find((c) => c.name === n);

test('SOC readiness: everything in place - ready, each link with what it found', async () => {
  const e = await socOf(deps());
  assert.equal(e.status, 'ready', JSON.stringify(e.to_fix));
  assert.match(byName(e, 'Logs arriving').detail, /last event 2 min ago/);
  assert.equal(byName(e, 'Detection rules running').detail, '2 rule(s) loaded');
  assert.equal(byName(e, 'Alerts in the last 24 h').detail, '1 raised');
  assert.equal(byName(e, 'Automatic triage').ok, true);
  assert.match(byName(e, 'SOAR proposes responses').detail, /1 playbook\(s\) propose automatically/);
  assert.equal(byName(e, 'SOC response approvers named').detail, '2 person(s) may approve SOC response actions');
  assert.equal(byName(e, 'E-mail relay for alerts').ok, true);
});

test('SOC readiness: what is missing is named with its fix (no AI key, triage off, no approvers, no SMTP, after-hours off)', async () => {
  const e = await socOf(deps({
    tracker: { summary: () => [] },
    analyst: { status: () => ({ enabled: false, reason: 'no Anthropic API key' }), settings: () => ({ auto: false, min_severity: 3, max_per_hour: 6 }) },
    state: stateWith({}),
    reportSchedules: { mailProblems: () => ['SMTP host not set'] },
    afterHoursMode: { config: () => ({ enabled: false }) },
  }));
  assert.equal(e.status, 'partial');
  const fix = Object.fromEntries(e.to_fix.map((x) => [x.name, x.fix]));
  assert.deepEqual(Object.keys(fix).sort(), ['AI analysis', 'After-hours paging', 'Automatic triage', 'E-mail relay for alerts', 'Logs arriving', 'SOC response approvers named']);
  assert.match(byName(e, 'Logs arriving').detail, /nothing received yet/);
  assert.match(fix['AI analysis'], /netops-setup\.sh --set-key/); assert.match(byName(e, 'AI analysis').detail, /no Anthropic API key/);
  assert.match(fix['Automatic triage'], /AI SOC Analyst → Works on its own/);
  assert.match(fix['E-mail relay for alerts'], /Notification & Escalation/); assert.match(byName(e, 'E-mail relay for alerts').detail, /SMTP host not set/);
  assert.match(fix['SOC response approvers named'], /never the requester, never an AI/);
  assert.equal(byName(e, 'SOAR proposes responses').ok, true, 'SOAR set to propose: fine');
});

test('SOC readiness: a module that throws or is missing reads as unknown, never a crash; no alerts module - no SOC entry', async () => {
  const boom = () => { throw new Error('synthetic failure'); };
  const e = await socOf(deps({ tracker: { summary: boom }, detector: { rules: boom }, analyst: { status: boom, settings: boom }, soar: undefined, reportSchedules: undefined, afterHoursMode: undefined }));
  assert.ok(e, 'still listed');
  for (const n of ['Logs arriving', 'Detection rules running', 'AI analysis', 'E-mail relay for alerts']) assert.equal(byName(e, n).ok, null, n + ' unknown');
  assert.equal(byName(e, 'Logs arriving').detail, 'could not be read');
  assert.equal(e.status, 'ready', 'unknown is not a failure');
  assert.equal(await socOf(deps({ alerts: undefined })), undefined);
});
