// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * The AI Security Swarm's machine learning - explainable, deterministic, in code (no model call, nothing the model can steer).
 *
 *   familyOf(alert)                 the rule family an alert belongs to: SENTRA-AUTH-001 -> AUTH (the unit the dispatch model learns on)
 *   learnDispatch(runs)             from past swarm runs: per family, how often each specialist was sent and how often it came back with
 *                                   at least one CITED (verified) claim
 *   dispatch(model, family, cands)  the posterior mean P(useful) = (useful + 1) / (sent + 2) - a Beta(1, 1) prior updated by the counts -
 *                                   per specialist; used only once the family has MIN_HISTORY runs (below it the rules decide alone and
 *                                   the plan says so). Above it: specialists ordered by P, one sent >= MIN_PAIR times with P < DROP_BELOW
 *                                   is left out, one with P >= ADD_ABOVE is added even when no rule picked it.
 *   riskFusion(input)               one 0-100 incident score from the signals code read in the tool results (tools.js signal()): every
 *                                   point is a named row {factor, points, why}; nothing the model wrote adds a point
 *   entityGraph(sets)               entities as nodes, co-occurrence in the trigger or in one specialist's verified finding as edges
 *   relatedAlerts(alerts, keys, o)  open alerts sharing a user / host / IP / mailbox with the swarm's verified entities within a window -
 *                                   suggested to merge into the same case (a person decides)
 *   precision(learn)                per specialist, from people's accept / reject of the drafts it contributed cited evidence to:
 *                                   (accepted + 1) / (decided + 2), shown from MIN_DECISIONS decisions
 */
const MIN_HISTORY = 20, MIN_PAIR = 5, DROP_BELOW = 0.1, ADD_ABOVE = 0.6, MIN_DECISIONS = 3;
const r2 = (x) => Math.round(x * 100) / 100;

function familyOf(a) {
  if (!a) return 'none';
  const m = /^[A-Z]+-([A-Z0-9]+)-/.exec(String(a.rule_id || ''));
  if (m) return m[1];
  return String(a.src_type || a.source || 'other').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12) || 'OTHER';
}

function learnDispatch(runs) {
  const fam = new Map();
  for (const r of runs || []) {
    if (!r || r.state !== 'done' || !r.family) continue;
    const f = fam.get(r.family) || { runs: 0, spec: {} }; f.runs++;
    for (const a of r.agents || []) {
      if (a.state !== 'done' && a.state !== 'stopped') continue;
      const s = f.spec[a.id] || (f.spec[a.id] = { sent: 0, useful: 0 }); s.sent++; if ((a.verified || 0) > 0) s.useful++;
    }
    fam.set(r.family, f);
  }
  return fam;
}

function dispatch(model, family, candidates, enabled) {
  const f = model.get(family) || { runs: 0, spec: {} };
  const p = (id) => { const s = f.spec[id] || { sent: 0, useful: 0 }; return { id, sent: s.sent, useful: s.useful, p: r2((s.useful + 1) / (s.sent + 2)) }; };
  const out = { family, used: f.runs >= MIN_HISTORY, history: f.runs, min_history: MIN_HISTORY, probabilities: enabled.map(p), add: [], drop: [] };
  if (!out.used) { out.note = 'the dispatch model has ' + f.runs + ' past run(s) of ' + family + ' and needs ' + MIN_HISTORY + ' - the rules decide alone'; return out; }
  const P = new Map(out.probabilities.map((x) => [x.id, x]));
  for (const x of out.probabilities) {
    if (!candidates.includes(x.id) && x.sent >= MIN_PAIR && x.p >= ADD_ABOVE) out.add.push(x.id);
    if (candidates.includes(x.id) && x.sent >= MIN_PAIR && x.p < DROP_BELOW) out.drop.push(x.id);
  }
  const kept = candidates.filter((id) => !out.drop.includes(id)).concat(out.add);
  if (!kept.length && candidates.length) { out.drop = out.drop.filter((id) => id !== candidates[0]); kept.push(candidates[0]); }   // never send nobody
  out.order = kept.sort((a, b) => P.get(b).p - P.get(a).p);
  out.note = 'learned from ' + f.runs + ' past run(s) of ' + family + ': specialists ordered by how often they came back with cited evidence';
  return out;
}

// ---- risk fusion
const TIER = { critical: 20, high: 14, elevated: 7 };
const FALCON_HOST = { contained: 15, rfm: 10, stale: 5 };
function riskFusion(o) {
  const sg = o.signals || {}, rows = [], add = (factor, points, why) => rows.push({ factor, points: Math.max(0, Math.round(points)), why });
  const sev = Math.max(0, Math.min(4, Number(o.severity) || 0));
  add('alert severity', o.severity == null ? 0 : sev * 5, o.severity == null ? 'no alert in the trigger - 0 points' : 'the trigger is severity ' + sev + ' (5 points per level)');
  const ue = (sg.ueba || []).filter((x) => TIER[x.tier]).sort((a, b) => TIER[b.tier] - TIER[a.tier])[0];
  add('behaviour (UEBA)', ue ? TIER[ue.tier] : 0, ue ? ue.entity + ' is rated ' + ue.tier + ' (risk ' + ue.score + ') by UEBA' : (sg.ueba ? 'UEBA rates the entities below elevated' : 'UEBA not read - 0 points'));
  const fh = (sg.falcon_hosts || []).sort((a, b) => (FALCON_HOST[b.state] || 0) - (FALCON_HOST[a.state] || 0))[0], fl = sg.falcon;
  const fp = Math.min(20, (fh ? FALCON_HOST[fh.state] || 0 : 0) + (fl ? (fl.critical ? 8 : fl.high ? 4 : 0) : 0));
  add('endpoint (Falcon)', fp, [fh ? fh.host + ' is ' + fh.state + ' in Falcon' : '', fl ? (fl.critical ? fl.critical + ' critical' : fl.high ? fl.high + ' high' : 'no critical / high') + ' open Falcon detection(s) across the fleet' : ''].filter(Boolean).join('; ') || 'Falcon not read - 0 points');
  add('data loss (DLP)', sg.dlp ? Math.min(15, 5 * sg.dlp.high) : 0, sg.dlp ? sg.dlp.high + ' high DLP finding(s) open (5 points each, at most 15)' : 'DLP not read - 0 points');
  add('backup ransomware flag', sg.backup && sg.backup.open ? (sg.backup.worst === 'critical' ? 15 : 10) : 0, sg.backup ? (sg.backup.open ? sg.backup.open + ' ransomware-like change flag(s) in Microsoft 365 backup runs (' + (sg.backup.worst || 'flagged') + ')' : 'no ransomware-like flag in the backup runs') : 'Microsoft 365 backup not read - 0 points');
  const ex = (sg.exposure && sg.exposure.critical ? 8 : 0) + ((sg.patch || []).length ? 7 : 0);
  add('exposure', Math.min(12, ex), [sg.exposure ? sg.exposure.critical + ' critical vulnerability finding(s) open' : '', (sg.patch || []).length ? sg.patch.map((x) => x.host + ' ' + x.status).join(', ') : ''].filter(Boolean).join('; ') || 'vulnerabilities / patches not read - 0 points');
  const hits = (sg.intel || []).length;
  add('threat intel', Math.min(20, 10 * hits), hits ? sg.intel.map((x) => x.value).join(', ') + ' on ' + hits + ' threat list lookup(s) (10 points each, at most 20)' : 'no indicator on a threat list');
  const crit = (o.critical || []).sort((a, b) => (b.level === 'critical') - (a.level === 'critical'))[0];
  add('asset criticality', crit ? (crit.level === 'critical' ? 15 : crit.level === 'high' ? 8 : 0) : 0, crit ? crit.entity + ' is rated ' + crit.level + ' (SOC Performance -> asset criticality)' : 'no entity rated critical or high');
  add('identity', sg.identity && sg.identity.risky_high ? 5 : 0, sg.identity ? sg.identity.risky_high + ' user(s) rated high risk by Entra ID' : 'Entra ID risk not read - 0 points');
  add('network (NDR)', sg.ndr && sg.ndr.detections ? 8 : 0, sg.ndr ? sg.ndr.detections + ' NDR detection(s) on the hosts looked at' : 'no NDR detection read');
  const c = Number(o.corroborating) || 0;
  add('corroboration', c >= 3 ? 10 : c === 2 ? 5 : 0, c + ' specialist(s) came back with cited evidence (2: 5 points, 3 or more: 10)');
  const total = rows.reduce((s, x) => s + x.points, 0);
  return { score: Math.min(100, total), band: total >= 70 ? 'high' : total >= 40 ? 'medium' : 'low', points: rows, capped: total > 100 };
}
// several specialists' signals into one bag (arrays joined, the larger count kept)
function mergeSignals(list) {
  const out = {};
  for (const s of list || []) for (const [k, v] of Object.entries(s || {})) {
    if (Array.isArray(v)) out[k] = (out[k] || []).concat(v);
    else if (v && typeof v === 'object') { out[k] = out[k] || {}; for (const [kk, vv] of Object.entries(v)) out[k][kk] = typeof vv === 'number' ? Math.max(out[k][kk] || 0, vv) : (out[k][kk] || vv); }
  }
  return out;
}

// ---- entity graph
const keyOf = (type, value) => type + ':' + String(value || '').trim().toLowerCase();
function entityGraph(sets) {
  const nodes = new Map(), edges = new Map();
  for (const s of sets || []) {
    const ks = [];
    for (const e of s.entities || []) {
      const k = keyOf(e.type, e.value); if (!e.value) continue;
      const nd = nodes.get(k) || { id: k, type: e.type, value: String(e.value).slice(0, 200), sources: [], verified: false };
      if (!nd.sources.includes(s.source)) nd.sources.push(s.source); nd.verified = nd.verified || !!e.verified; nodes.set(k, nd);
      if (e.verified && !ks.includes(k)) ks.push(k);
    }
    for (let i = 0; i < ks.length; i++) for (let j = i + 1; j < ks.length; j++) {
      const [a, b] = [ks[i], ks[j]].sort(), k = a + '|' + b, ed = edges.get(k) || { a, b, weight: 0, via: [] };
      ed.weight++; if (!ed.via.includes(s.source)) ed.via.push(s.source); edges.set(k, ed);
    }
  }
  return { nodes: [...nodes.values()].slice(0, 60), edges: [...edges.values()].sort((x, y) => y.weight - x.weight).slice(0, 120) };
}

function relatedAlerts(all, keys, o = {}) {
  const want = new Set(keys), from = (o.now || Date.now()) - (o.windowH || 72) * 3600000, skip = new Set(o.exclude || []), out = [];
  for (const a of all || []) {
    if (skip.has(a.id) || (a.ts_last || a.created || 0) < from || String(a.status || '').startsWith('closed-')) continue;
    const shared = o.entitiesOf(a).filter((k) => want.has(k));
    if (shared.length) out.push({ id: a.id, rule_name: String(a.rule_name || a.rule_id || '').slice(0, 200), severity: a.severity || 0, case_id: a.case_id || '', shared, ts_last: a.ts_last || null });
  }
  return out.sort((x, y) => y.shared.length - x.shared.length || y.severity - x.severity).slice(0, o.limit || 20);
}

function precision(learn, ids) {
  const d = (learn && learn.spec) || {};
  return ids.map((id) => { const x = d[id] || { accepted: 0, rejected: 0 }, n = x.accepted + x.rejected;
    return { id, accepted: x.accepted, rejected: x.rejected, decided: n, precision: n >= MIN_DECISIONS ? r2((x.accepted + 1) / (n + 2)) : null,
      note: n >= MIN_DECISIONS ? 'Beta(1, 1) posterior mean of drafts accepted where this specialist cited evidence' : n + ' decision(s) so far - shown from ' + MIN_DECISIONS }; });
}

module.exports = { familyOf, learnDispatch, dispatch, riskFusion, mergeSignals, entityGraph, relatedAlerts, precision, keyOf, MIN_HISTORY, MIN_PAIR, DROP_BELOW, ADD_ABOVE, MIN_DECISIONS };
