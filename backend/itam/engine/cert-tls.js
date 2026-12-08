// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const { body } = require('./check');
const { guardOf } = require('./errors');
const { isHuman } = require('./approve-scopes');
const { probeEndpoint, capabilities } = require('./tls-probe');
/*
 * TLS checks - protocol and cipher grading of every certificate endpoint (Certificates -> TLS checks). The endpoints are the
 * certificate inventory (engine/certs.js: same scope, same discovery); the probe is engine/tls-probe.js (TLS handshakes only,
 * one HEAD / for HSTS); the grade and its reasons are decided in Python (pyengine/tls_rules.py) - this module reads, bounds the
 * run, merges the fleet-side settings with their source, checks roles, commits and audits.
 *   fleet       FortiGate admin TLS / strong-crypto / SSL-VPN minimum (the SIEM's GET /netops/crypto-facts, read-only through the
 *               SIEM link), Windows SCHANNEL TLS 1.0 / 1.1 and Exchange TLS (Baseline Hardening, the Windows agent), the
 *               minimum TLS of each Azure data store (Azure Cloud Servers) - each row says where it was read; not read is said
 *   exposure    public = a Domains & Hosting site, a public address, or internet-facing on Attack Surface; internal = Attack
 *               Surface is installed and does not list it; otherwise not known (HSTS is then required only by the policy)
 *   bounds      endpoints in parallel (policy concurrency, default 4), handshakes one after another per endpoint, a timeout per
 *               handshake, a deadline per endpoint, a handshake budget per run; the run is guardOf('certs.tls'), every
 *               policy.every_hours (default 24), rescheduled in finally
 *   plans       a failed check is fixed by a PERSON on the device: "Propose fix" records a MANUAL four-eyes plan (the steps are
 *               the fix text for the device kind), a different person approves, the proposer marks it done, and the next scan
 *               verifies it (the check is no longer failed AND was read). Nothing here changes a device. A service or AI
 *               identity never proposes or approves. FortiGate stays a manual plan as well (no write is added).
 *   GET  /certs/tls                       viewer    grades, reasons, matrix, fleet settings, counts (owners for operators only)
 *   POST /certs/tls/scan                  operator  {id?} probe now (answers within 20 s or says it is running)        audited
 *   POST /certs/tls/policy                admin     {hsts_internal?, every_hours?, exclusions?[{endpoint_id, checks?[], reason}]}  audited
 *   POST /certs/tls/plans                 operator  {endpoint_id, code, reason, window?}                                audited
 *   POST /certs/tls/plans/:id/decide      operator  {decision: approved|rejected, comment?}  (not the proposer)         audited
 *   POST /certs/tls/plans/:id/done        operator  {note}                                                             audited
 *   POST /certs/tls/plans/:id/cancel      operator  {reason}                                                           audited
 */
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const EP_ID = /^CE-\d{4,}$/, PLAN_ID = /^TP-\d{4,}$/;
const CODES = ['ssl3', 'rc4', 'null', 'export', 'no_modern', 'md5_sig', 'rsa_lt1024', 'tls10', 'tls11', '3des', 'weak_rsa', 'weak_ec', 'sha1_sig', 'static_rsa', 'cbc', 'dhe', 'no_tls13', 'hsts_missing', 'hsts_short', 'client_order', 'no_stapling'];
const PROTO_CODE = { ssl3: 'ssl3', tls10: 'tls10', tls11: 'tls11' }, SUITE_CODE = { rc4: 'rc4', null: 'null', export: 'export', '3des': '3des', static_rsa: 'static_rsa', cbc: 'ecdhe_cbc', dhe: 'dhe' };
const DEF = { hsts_internal: false, every_hours: 24, concurrency: 4, timeout_ms: 5000, deadline_ms: 90000, budget: 6000, max_endpoints: 500, exclusions: [] };
const SIEM_AS = { user: 'system:itam-pki', role: 'analyst' };
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
function privateIp(ip) {
  const m = IPV4.exec(ip); if (!m) return null;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && Number(m[3]) === 2) || (a === 198 && (b === 18 || b === 19 || b === 51)) || (a === 203 && b === 0 && Number(m[3]) === 113);
}

function createCertTls(app, C, opts = {}) {
  const now = opts.now || Date.now, store = app.store, probe = opts.probe || probeEndpoint;
  const iso = () => new Date(now()).toISOString();
  const TS = () => store.collection('cert_tls_scans'), PC = () => store.collection('cert_tls_policy'), PL = () => store.collection('cert_tls_plans'), RUN = () => store.collection('cert_tls_runs');
  const E = () => store.collection('cert_endpoints');
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action, target, detail }); };
  const every = (key, msg, extra) => { if (app.log && app.log.every) app.log.every('cert-tls:' + key, 3600000, 'warn', msg, extra || {}); };
  const SYS = { user: 'system:tls-check', role: '' };
  const policy = () => Object.assign({}, DEF, PC().get('policy') || {}, { id: undefined });

  // ---- what the rest of the platform read (each source on its own: one that fails hides nothing else)
  async function siem(path) {
    if (opts.siem) return opts.siem(path);
    const L = app.discovery && app.discovery.siem; if (!L || typeof L.call !== 'function') return { _down: 'the SIEM link is not configured' };
    let r;
    try { r = await L.call('GET', path, SIEM_AS); } catch (e) { every('siem', 'TLS checks: the SIEM link failed', { err: String(e.message).slice(0, 160) }); return { _down: 'the SIEM did not answer (' + String(e.message).slice(0, 120) + ')' }; }
    if (!r) return { _down: 'the SIEM did not answer' };
    if (r.status === 404) return { _down: 'the SIEM has no ' + path + ' route yet - update the SIEM' };
    if (r.status !== 200) return { _down: 'SIEM ' + path + ': HTTP ' + r.status };
    return r.json || {};
  }
  let fcache = null;
  async function fleet(force) {
    if (!force && fcache && now() - fcache.at < 10 * 60000) return fcache.v;
    const A = app.addons || {}, v = { fortigate: [], ssh: [], windows: [], azure: [], surface: null, sources: [] };
    const cf = await siem('/netops/crypto-facts');
    if (cf._down) { v.sources.push({ id: 'fortigate', label: 'FortiGate configuration (SIEM)', read: false, why: cf._down }); v.sources.push({ id: 'ssh', label: 'SSH host keys (SIEM)', read: false, why: cf._down }); v.ssh_read = false; v.fortigate_read = false; v.fortigate_why = cf._down; v.ssh_why = cf._down; }
    else {
      const fg = cf.fortigate || {}; v.fortigate = Array.isArray(fg.devices) ? fg.devices : []; v.fortigate_read = !!fg.read; v.fortigate_why = fg.why || ''; v.fortigate_at = fg.at || null;
      v.sources.push({ id: 'fortigate', label: 'FortiGate configuration (SIEM)', read: !!fg.read, why: fg.why || '', at: fg.at || null, devices: v.fortigate.length });
      v.ssh = ((cf.ssh || {}).devices) || []; v.ssh_read = true; v.sources.push({ id: 'ssh', label: 'SSH host keys (SIEM)', read: true, devices: v.ssh.length });
    }
    if (!A.hardening || typeof A.hardening.assess !== 'function') v.sources.push({ id: 'windows', label: 'Windows SCHANNEL (Baseline Hardening)', read: false, why: 'Baseline Hardening is not installed' });
    else {
      try {
        const h = await A.hardening.assess(false);
        for (const x of h.assets || []) {
          if (x.kind !== 'windows') continue;
          const cks = (x.checks || []).filter((c) => ['WIN-TLS10', 'WIN-TLS11', 'EX-TLS'].includes(c.id)).map((c) => ({ id: c.id, title: c.title, state: c.state, evidence: c.evidence, fix: c.fix }));
          if (cks.length) v.windows.push({ id: x.id, name: x.name, ip: x.ip, checks: cks });
        }
        v.sources.push({ id: 'windows', label: 'Windows SCHANNEL (Baseline Hardening)', read: true, devices: v.windows.length, why: v.windows.length ? '' : 'no Windows server with an agent snapshot yet' });
      } catch (e) { every('hardening', 'TLS checks: Baseline Hardening could not be read', { err: String(e.message).slice(0, 160) }); v.sources.push({ id: 'windows', label: 'Windows SCHANNEL (Baseline Hardening)', read: false, why: 'could not be read: ' + String(e.message).slice(0, 120) }); }
    }
    if (!A.azureCloud || typeof A.azureCloud.dataStores !== 'function') v.sources.push({ id: 'azure', label: 'Azure data stores', read: false, why: 'Azure Cloud Servers is not installed' });
    else {
      try {
        const d = A.azureCloud.dataStores({}, 'viewer');
        if (!d.read) v.sources.push({ id: 'azure', label: 'Azure data stores', read: false, why: d.note || 'not read' });
        else { v.azure = (d.rows || []).map((x) => ({ id: x.id, name: x.name, kind: x.kind, kind_label: (d.kind_labels || {})[x.kind] || x.kind, tls_min: x.tls_min, cmk: x.encryption ? x.encryption.cmk : null, public: x.public, location: x.location })); v.sources.push({ id: 'azure', label: 'Azure data stores', read: true, devices: v.azure.length, at: d.at || null }); }
      } catch (e) { every('azure', 'TLS checks: Azure data stores could not be read', { err: String(e.message).slice(0, 160) }); v.sources.push({ id: 'azure', label: 'Azure data stores', read: false, why: 'could not be read: ' + String(e.message).slice(0, 120) }); }
    }
    if (A.attackSurface && typeof A.attackSurface.build === 'function') {
      try { const b = await A.attackSurface.build(); v.surface = (b.rows || []).filter((r) => !r.shadow).map((r) => ({ ips: r.ips || [], host: String(r.host || '').toLowerCase(), name: String(r.name || '').toLowerCase() })); }
      catch (e) { every('surface', 'TLS checks: Attack Surface could not be read', { err: String(e.message).slice(0, 160) }); v.surface = null; }
    }
    fcache = { at: now(), v }; return v;
  }
  function exposure(ep, F) {
    const h = String(ep.host || '').toLowerCase();
    if (ep.source === 'domains') return { public: true, why: 'a Domains & Hosting site' };
    if (IPV4.test(h) && privateIp(h) === false) return { public: true, why: 'a public address' };
    if (F.surface) {
      const hit = F.surface.find((r) => r.ips.includes(h) || (h && (r.host === h || r.name === h)));
      return hit ? { public: true, why: 'internet-facing on Attack Surface' } : { public: false, why: 'not on Attack Surface' };
    }
    if (IPV4.test(h) && privateIp(h)) return { public: false, why: 'a private address' };
    return { public: null, why: 'exposure not known (Attack Surface not installed)' };
  }

  async function grade(force) {
    const F = await fleet(force), eps = E().all((x) => !x.retired), scans = {};
    for (const s of TS().all()) scans[s.id] = s.scan;
    const list = eps.map((e) => { const x = exposure(e, F); return { id: e.id, label: e.label, host: e.host, port: e.port, sni: e.sni, deploy_target: e.deploy_target, critical: e.critical, owner: e.owner, asset_id: e.asset_id, source: e.source, public: x.public, public_why: x.why }; });
    const r = await C.py.call('tls.grade', { endpoints: list, scans, policy: policy(), fleet: { fortigate: F.fortigate, windows: F.windows, azure: F.azure }, now: now() });
    if (!r || r.ok === false) {
      every('py', 'TLS checks: the rules (Python) did not answer', { cls: r && r.error_class, err: String((r && r.error) || '').slice(0, 200) });
      throw httpErr(409, 'The TLS rules run in Python and Python did not answer (' + ((r && r.error_class) || 'error') + ') - run the update so pyengine is installed');
    }
    return Object.assign(r, { sources: F.sources, fleet_facts: F });
  }

  // ---- the probe run: bounded, one at a time per endpoint, a handshake budget for the run
  let running = null;
  const progress = { total: 0, done: 0 };
  async function runScan(list, who) {
    const pol = policy(), budget = { left: pol.budget }, started = iso();
    progress.total = list.length; progress.done = 0;
    let ok = 0, bad = 0, i = 0;
    const worker = async () => {
      while (i < list.length) {
        const ep = list[i++];
        let s;
        try { s = await probe(ep.host, ep.port, ep.sni || '', { timeoutMs: pol.timeout_ms, deadlineMs: pol.deadline_ms, budget }); }
        catch (e) { s = { ok: false, at: now(), error: 'probe failed: ' + String(e.message).slice(0, 160) }; every('probe', 'TLS checks: a probe failed', { endpoint: ep.id, err: String(e.message).slice(0, 160) }); }
        TS().put({ id: ep.id, scan: s, at: iso() });
        if (s.ok) ok++; else bad++;
        progress.done++;
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, Math.min(pol.concurrency, list.length)) }, worker));
    const rec = { id: 'last', started_at: started, finished_at: iso(), by: who ? who.user : SYS.user, endpoints: list.length, read: ok, failed: bad, handshakes: pol.budget - budget.left, budget: pol.budget, budget_reached: budget.left <= 0 };
    RUN().put(rec);
    if (bad) every('unread', 'TLS checks: some endpoints could not be read', { failed: bad, of: list.length });
    audit(who || SYS, 'certs.tls.scan', list.length === 1 ? list[0].id : 'all', { endpoints: list.length, read: ok, failed: bad, handshakes: rec.handshakes, budget_reached: rec.budget_reached });
    await verifyPlans();
    return rec;
  }
  function startScan(id, who) {
    if (running) throw httpErr(409, 'a TLS scan is running (' + progress.done + ' of ' + progress.total + ' endpoints) - wait for it to finish');
    let list = id ? [E().get(id)].filter((x) => x && !x.retired) : E().all((x) => !x.retired);
    if (id && !list.length) throw httpErr(404, 'no certificate endpoint ' + id);
    const pol = policy();
    if (list.length > pol.max_endpoints) {   // the oldest read first; the rest in the next run
      const at = (e) => { const s = TS().get(e.id); return s ? Date.parse(s.at) || 0 : 0; };
      list = list.slice().sort((a, b) => at(a) - at(b)).slice(0, pol.max_endpoints);
    }
    running = runScan(list, who).finally(() => { running = null; });
    return running;
  }

  // ---- policy (admin)
  function setPolicy(b, who) {
    if (!isHuman(who.user)) throw httpErr(403, 'a person changes the TLS policy - not a service or AI identity');
    const p = Object.assign({}, PC().get('policy') || {}, { id: 'policy' });
    if (b.hsts_internal !== undefined) p.hsts_internal = b.hsts_internal;
    if (b.every_hours !== undefined) p.every_hours = b.every_hours;
    if (b.exclusions !== undefined) {
      const known = new Set(E().all((x) => !x.retired).map((x) => x.id));
      for (const [i, x] of b.exclusions.entries()) if (!known.has(x.endpoint_id)) throw httpErr(400, 'exclusions[' + i + '].endpoint_id: no certificate endpoint ' + x.endpoint_id);
      p.exclusions = b.exclusions.map((x) => Object.assign({}, x, { by: who.user, at: iso() }));
    }
    p.updated_by = who.user; p.updated_at = iso(); PC().put(p);
    audit(who, 'certs.tls.policy', 'policy', { hsts_internal: p.hsts_internal, every_hours: p.every_hours, exclusions: (p.exclusions || []).map((x) => ({ endpoint_id: x.endpoint_id, checks: x.checks || [], reason: x.reason })) });
    return policy();
  }

  // ---- manual four-eyes plans
  const seq = () => { let n = PL().all().length + 1, id; do { id = 'TP-' + String(n++).padStart(4, '0'); } while (PL().get(id)); return id; };
  function planView(p, named) {
    return Object.assign({}, p, named ? {} : { proposed_by: undefined, decided_by: undefined, done_by: undefined, reason: undefined, comment: undefined, done_note: undefined, cancelled_by: undefined });
  }
  async function proposePlan(b, who, via) {
    if (!isHuman(who.user)) throw httpErr(403, 'a person proposes a fix - not a service or AI identity');
    const ep = E().get(b.endpoint_id); if (!ep || ep.retired) throw httpErr(404, 'endpoint_id: no certificate endpoint ' + b.endpoint_id);
    const g = await grade(false), row = g.endpoints.find((x) => x.id === ep.id);
    const r = row && row.reasons.find((x) => x.code === b.code && !x.excluded);
    if (!row || row.state !== 'graded') throw httpErr(409, 'scan the endpoint first: a fix is proposed for a check the last scan failed');
    if (!r) throw httpErr(409, 'code: the last scan of ' + row.label + ' does not fail "' + b.code + '" - nothing to fix');
    if (PL().all((x) => x.endpoint_id === ep.id && x.code === b.code && ['proposed', 'approved', 'done'].includes(x.status)).length) throw httpErr(409, 'a plan for this is already open');
    const p = { id: seq(), endpoint_id: ep.id, endpoint: row.label, code: b.code, title: r.title, deploy_target: row.deploy_target, deploy_target_name: row.deploy_target_name,
      steps: [r.fix, 'Make the change in the agreed window (the platform changes nothing on the device).', 'Mark the plan done; the next TLS scan verifies the check no longer fails.'],
      reason: b.reason, window: b.window || '', status: 'proposed', proposed_by: who.user, via: via || null, at: iso() };
    PL().put(p);
    audit(who, 'certs.tls.plan.propose', p.id, { endpoint: ep.id, code: p.code, deploy_target: p.deploy_target, via: p.via });
    return planView(p, true);
  }
  function decidePlan(id, b, who) {
    if (!isHuman(who.user)) throw httpErr(403, 'only a person approves: ' + who.user + ' is a service / AI identity');
    const p = PL().get(id); if (!p) throw httpErr(404, 'no TLS fix plan ' + id);
    if (p.status !== 'proposed') throw httpErr(409, 'only a proposed plan is decided - this one is ' + p.status);
    if (String(p.proposed_by).toLowerCase() === String(who.user).toLowerCase()) throw httpErr(403, 'four-eyes: ' + who.user + ' proposed this plan - another person approves it');
    if (b.decision === 'rejected' && !(b.comment && b.comment.length >= 5)) throw httpErr(400, 'comment: say why it is rejected');
    Object.assign(p, { status: b.decision, decided_by: who.user, decided_at: iso(), comment: b.comment || '' }); PL().put(p);
    audit(who, 'certs.tls.plan.' + (b.decision === 'approved' ? 'approve' : 'reject'), id, { endpoint: p.endpoint_id, code: p.code, proposed_by: p.proposed_by });
    return planView(p, true);
  }
  function donePlan(id, b, who) {
    if (!isHuman(who.user)) throw httpErr(403, 'a person marks a plan done');
    const p = PL().get(id); if (!p) throw httpErr(404, 'no TLS fix plan ' + id);
    if (p.status !== 'approved') throw httpErr(409, 'only an approved plan is marked done - this one is ' + p.status);
    Object.assign(p, { status: 'done', done_by: who.user, done_at: iso(), done_note: b.note }); PL().put(p);
    audit(who, 'certs.tls.plan.done', id, { endpoint: p.endpoint_id, code: p.code });
    return planView(p, true);
  }
  function cancelPlan(id, b, who) {
    if (!isHuman(who.user)) throw httpErr(403, 'a person cancels a plan');
    const p = PL().get(id); if (!p) throw httpErr(404, 'no TLS fix plan ' + id);
    if (!['proposed', 'approved', 'done'].includes(p.status)) throw httpErr(409, 'a ' + p.status + ' plan cannot be cancelled');
    Object.assign(p, { status: 'cancelled', cancelled_by: who.user, cancelled_at: iso(), cancel_reason: b.reason }); PL().put(p);
    audit(who, 'certs.tls.plan.cancel', id, { endpoint: p.endpoint_id, code: p.code, reason: b.reason });
    return planView(p, true);
  }
  // a check is fixed only when the scan READ it and it is no longer failed (a protocol / suite must be refused, not unread)
  function fixedNow(row, code) {
    if (!row || row.state !== 'graded') return { ok: false, why: 'the endpoint was not read' };
    const m = row.matrix || {};
    if (PROTO_CODE[code]) { const s = (m.protocols || []).find((x) => x.id === PROTO_CODE[code]); if (!s || s.state !== 'refused') return { ok: false, why: (s ? s.state : 'not read') + ' on the last scan' }; }
    if (SUITE_CODE[code]) { const s = (m.suites || []).find((x) => x.id === SUITE_CODE[code]); if (!s || s.state !== 'refused') return { ok: false, why: (s ? s.state : 'not read') + ' on the last scan' }; }
    if ((code === 'hsts_missing' || code === 'hsts_short') && !(row.hsts && row.hsts.state === 'present')) return { ok: false, why: 'HSTS ' + ((row.hsts && row.hsts.state) || 'not read') + ' on the last scan' };
    const still = row.reasons.some((x) => x.code === code);
    return still ? { ok: false, why: 'still failed on the last scan' } : { ok: true, why: 'the scan of ' + (row.scanned_at ? new Date(row.scanned_at).toISOString().slice(0, 16) : 'now') + ' no longer fails it' };
  }
  async function verifyPlans() {
    const open = PL().all((x) => ['approved', 'done'].includes(x.status)); if (!open.length) return;
    const g = await grade(false);
    for (const p of open) {
      const c = fixedNow(g.endpoints.find((x) => x.id === p.endpoint_id), p.code);
      p.last_check = { at: iso(), ok: c.ok, why: c.why };
      if (c.ok) { p.status = 'verified'; p.verified_at = iso(); p.verified_why = c.why; audit(SYS, 'certs.tls.plan.verified', p.id, { endpoint: p.endpoint_id, code: p.code, why: c.why }); }
      PL().put(p);
    }
  }

  async function view(who) {
    const op = who && ['operator', 'admin'].includes(who.role);
    const g = await grade(false), pol = policy();
    const endpoints = g.endpoints.map((r) => (op ? r : Object.assign({}, r, { owner: undefined })));
    const last = RUN().get('last') || null;
    return { generated_at: iso(), counts: g.counts, by_code: g.by_code, endpoints, fleet: g.fleet, sources: g.sources, baseline: g.baseline, rules: g.rules,
      policy: { hsts_internal: !!pol.hsts_internal, every_hours: pol.every_hours, exclusions: op ? pol.exclusions : (pol.exclusions || []).map((x) => ({ endpoint_id: x.endpoint_id, checks: x.checks || [], reason: x.reason })), updated_by: op ? pol.updated_by : undefined, updated_at: pol.updated_at },
      local: capabilities(), run: running ? { status: 'running', done: progress.done, total: progress.total } : last ? Object.assign({ status: 'idle' }, last, op ? {} : { by: undefined }) : { status: 'never' },
      plans: PL().all().sort((a, b) => String(b.at).localeCompare(String(a.at))).slice(0, 300).map((p) => planView(p, op)), codes: CODES,
      empty: endpoints.length ? null : 'No certificate endpoint yet - add endpoints or run Discover on the Endpoints tab; every endpoint in the certificate inventory is graded here.' };
  }

  const RS = { timer: null, stopped: false };
  function start() {
    if (app.noTimers || opts.noTimer || RS.timer) return;
    const job = guardOf(app, 'certs.tls', () => startScan('', null));
    const loop = (ms) => { RS.timer = setTimeout(async () => { try { await job(); } finally { if (!RS.stopped) loop(Math.max(1, Number(policy().every_hours) || 24) * 3600000); } }, ms); if (RS.timer.unref) RS.timer.unref(); };
    loop(10 * 60000);
  }
  function stop() { RS.stopped = true; if (RS.timer) clearTimeout(RS.timer); RS.timer = null; }
  return { view, grade, fleet, startScan, running: () => running, progress, setPolicy, proposePlan, decidePlan, donePlan, cancelPlan, fixedNow, verifyPlans, start, stop, policy };
}

const wait = () => Number(process.env.SENTRA_CERT_WAIT_MS) || 20000;
function registerCertTlsRoutes(srv, app, T) {
  const pid = (ctx) => { const id = String(ctx.params.id || ''); if (!PLAN_ID.test(id)) throw httpErr(400, 'id must be a TLS fix plan id (TP-nnnn)'); return id; };
  srv.route('GET', '/certs/tls', (ctx) => { ctx.need('viewer'); return T.view(ctx.who); });
  srv.route('POST', '/certs/tls/scan', async (ctx) => {
    ctx.need('operator');
    const b = body(ctx.body).str('id', { max: 12, re: EP_ID, msg: 'id must be a certificate endpoint id (CE-nnnn)' }).done();
    const pr = T.startScan(b.id || '', ctx.who);
    const r = await Promise.race([pr, new Promise((ok) => { const t = setTimeout(() => ok(null), wait()); if (t.unref) t.unref(); })]);
    return r ? Object.assign({ status: 'done' }, r) : { status: 'running', done: T.progress.done, total: T.progress.total, note: 'Still probing - the grades appear when it finishes.' };
  });
  srv.route('POST', '/certs/tls/policy', (ctx) => {
    ctx.need('admin');
    const b = body(ctx.body).bool('hsts_internal').int('every_hours', { min: 6, max: 168 }).list('exclusions', { max: 200 }).done();
    if (b.exclusions) b.exclusions = b.exclusions.map((x, i) => {
      const f = 'exclusions[' + i + ']';
      if (!x || typeof x !== 'object' || Array.isArray(x)) throw httpErr(400, f + ' must be {endpoint_id, checks?, reason}');
      try {
        return body(x).str('endpoint_id', { required: true, re: EP_ID, msg: 'endpoint_id must be a certificate endpoint id (CE-nnnn)' }).list('checks', { max: CODES.length, item: CODES, unique: true })
          .str('reason', { required: true, min: 5, max: 300 }).done();
      } catch (e) { throw httpErr(400, f + '.' + e.message); }   // name the entry: exclusions[2].reason is required
    });
    return T.setPolicy(b, ctx.who);
  });
  srv.route('POST', '/certs/tls/plans', (ctx) => {
    ctx.need('operator');
    const b = body(ctx.body).str('endpoint_id', { required: true, re: EP_ID, msg: 'endpoint_id must be a certificate endpoint id (CE-nnnn)' }).oneOf('code', CODES, { required: true })
      .str('reason', { required: true, min: 10, max: 500 }).str('window', { max: 80 }).done();
    return T.proposePlan(b, ctx.who);
  });
  srv.route('POST', '/certs/tls/plans/:id/decide', (ctx) => {
    ctx.need('operator');
    const b = body(ctx.body).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 400 }).done();
    return T.decidePlan(pid(ctx), b, ctx.who);
  });
  srv.route('POST', '/certs/tls/plans/:id/done', (ctx) => { ctx.need('operator'); const b = body(ctx.body).str('note', { required: true, min: 3, max: 400 }).done(); return T.donePlan(pid(ctx), b, ctx.who); });
  srv.route('POST', '/certs/tls/plans/:id/cancel', (ctx) => { ctx.need('operator'); const b = body(ctx.body).str('reason', { required: true, min: 5, max: 300 }).done(); return T.cancelPlan(pid(ctx), b, ctx.who); });
}

module.exports = { createCertTls, registerCertTlsRoutes, privateIp, CODES };
