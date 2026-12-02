// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Pirated & unauthorised software ({P} = /api/itam; page software-piracy.html). A scan for piracy INDICATORS over what the platform
 * already holds - every finding names its evidence and is an indicator for a person to review, not proof:
 *   inventory   the software the endpoint agents and imports report per asset (model/software.js), matched case-insensitively and
 *               word-bounded against the curated lists in piracy-indicators.json: activation tools (KMSpico, KMSAuto, KMS_VL_ALL,
 *               Microsoft Toolkit, AAct, Re-Loader, HWIDGen, MAS ...), crack / keygen / repack markers, release-group TAGS
 *               ("[FitGirl]", "- CODEX", "by xatab" - a bare word such as "Codex" is not one), and commercial products installed from a
 *               publisher that is not the vendor (or with none) - "Adobe Photoshop" from "Adobe" is fine, from "Team X" or nobody is
 *               an indicator. The allow phrases ("KMS Client Setup Keys", VAMT ...) are never indicators.
 *   logs        the SIEM looks for the same lists in its logs (SIEM engine/soc/piracy.js, POST /api/soc/piracy/evidence): activators
 *               and crack tools run (4688 / Sysmon 1: name, original name, hash, command line), "slmgr /skms" / Software Protection
 *               12288 pointing at a KMS host that is NOT the organisation's own (an administrator sets it), Office / Windows
 *               not-genuine and activation-failed events, EDR / Defender detections (HackTool:Win32/AutoKMS, ...Keygen), DNS lookups
 *               of public KMS servers and activation / warez sites, FortiGate piracy / P2P categories and .torrent / keygen downloads.
 *   edr api     CrowdStrike Falcon alerts IT Asset Management already reads (engine/falcon-manager.js) and Microsoft Defender alerts
 *               the SIEM reads from Graph (GET /api/soc/m365/security - a user, no device: attributed through the asset custodian).
 *   licensing   reused from the Software & Licences studio: commercial software with no licence, licences over-deployed (true-up from
 *               the licence's own cost) - shown as "unlicensed / over-deployed", NOT as a piracy indicator.
 *   score       per device, 0-100, explainable: each finding adds its weight (an activator the EDR found outweighs a name match),
 *               scaled by recency (7 / 30 days), corroboration across independent sources (x1.25 for two, x1.5 for three or more)
 *               and the studio's rarity model (a product rare for that asset type) - every point listed with its reason.
 *   actions     propose removal / reimaging / a block-policy entry (operator, a person) -> a DIFFERENT named person approves
 *               (app.approveGate 'eng:desktop'; never the proposer, never a service / AI identity) -> a person does it (Endpoint
 *               Central, a software policy) and marks it done (a block-policy entry is then written to the studio's software
 *               policy by that person) -> the next scan verifies: gone = verified, still reported after the work = not verified.
 *               Nothing here runs on an endpoint or removes software. False positive (with a reason) and approved / legitimately
 *               licensed (with a licence from the licence register) are marked by an operator, audited.
 *   AI          "Ask about software compliance" (operators): one guarded model call with no tools (ai-guard: budget, redaction,
 *               untrusted data, UNTRUSTED_RULE); it can only SUGGEST a proposal, which the code checks against the scan and a
 *               person must still raise and another person approve. User names never reach the model.
 * PDPL: user names in the evidence are shown to operators and administrators only, and each read that shows them is audited;
 * viewers see counts. Cost exposure is for operators and above.
 *   GET  /software-piracy                          viewer    the scan (names / cost: operator+, audited when named)
 *   GET  /software-piracy/devices/:key             viewer    one device's evidence per source (names: operator+, audited)
 *   POST /software-piracy/scan                     operator  scan again now                                            audited
 *   POST /software-piracy/findings/:id/mark        operator  {status: false_positive|approved|open, reason, licence_id?} audited
 *   POST /software-piracy/proposals                operator  {device_key, action: remove|reimage|block_policy, finding_ids[], reason}
 *   POST /software-piracy/proposals/:id/decide     approver  {decision: approved|rejected, comment?} four-eyes            audited
 *   POST /software-piracy/proposals/:id/done       operator  {note} - a person did it                                  audited
 *   GET  /software-piracy/lists                    operator  the indicator lists in force (shipped file + the administrator's changes)
 *   PUT  /software-piracy/lists                    admin     {list, add[], remove[], rules[] (impersonation), reason}        audited
 *   PUT  /software-piracy/settings                 admin     {org_kms_hosts[], window_days}                                audited
 *   POST /software-piracy/ask                      operator  {question?}                                                 audited
 */
const crypto = require('node:crypto');
const { body, param } = require('./check');
const { isHuman } = require('./approve-scopes');
const { guardOf } = require('./errors');
const { productKey } = require('./model/software');
const G = require('./ai-guard');
const SHIPPED = require('./piracy-indicators.json');

const DAY = 86400000, CACHE_MS = 300000, MODEL = 'claude-opus-5-5';
const CLOSED = { retired: 1, disposed: 1 };
const SYS = { user: 'system:software-piracy', role: 'analyst' };
const TERM = /^[A-Za-z0-9 ._+()'&:/!-]{2,80}$/, EXE = /^[A-Za-z0-9 ._()+-]{3,80}$/, HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/;
const HOST = /^(?=.{3,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const IP4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
// list -> [kind of entry, what it is]; the page and the admin route use the same table
const LISTS = {
  activators: ['term', 'Activation tools (installed software, command lines)'], crack_markers: ['term', 'Crack / keygen / repack markers in software names'],
  release_groups: ['term', 'Release-group tags ("[TAG]", "- TAG", "by TAG", "TAG repack")'], allow_phrases: ['term', 'Never an indicator (legitimate names)'],
  processes: ['exe', 'Process file names of activators and cracks'], cmdline_markers: ['term', 'Command-line markers'], hashes: ['hash', 'File hashes (MD5 / SHA-1 / SHA-256)'],
  threat_names: ['term', 'EDR / antivirus detection-name words'], kms_domains: ['host', 'Public KMS servers'], warez_domains: ['host', 'Activation / crack / warez sites'],
  web_categories: ['term', 'Web-filter categories'], download_markers: ['term', 'Download URL markers'], impersonation: ['rule', 'Commercial products and their real publishers'],
};
// kind -> [points, family, label]
const W = {
  edr: [40, 'edr', 'EDR / antivirus detection'], defender_alert: [30, 'edr', 'Microsoft Defender alert'], activator_process: [30, 'process', 'activator / crack ran'],
  kms_foreign: [30, 'activation', 'activated against a foreign KMS host'], activator_installed: [25, 'inventory', 'activation tool installed'], crack_installed: [20, 'inventory', 'crack / keygen marker'],
  release_group: [15, 'inventory', 'release-group tag'], impersonation: [15, 'inventory', 'commercial product, wrong publisher'], impersonation_nopub: [8, 'inventory', 'commercial product, no publisher'],
  not_genuine: [12, 'activation', 'not-genuine / unlicensed product event'], activation_failed: [6, 'activation', 'activation failed'], dns_kms: [20, 'network', 'looked up a public KMS server'],
  dns_warez: [10, 'network', 'looked up an activation / warez site'], torrent_download: [10, 'network', '.torrent / keygen download'], web_piracy: [6, 'network', 'piracy / P2P web category'],
};
const FAMILY = { inventory: 'installed software', process: 'process creation', activation: 'Windows / Office activation', edr: 'EDR / antivirus', network: 'DNS / web filter' };
const ACTIONS = { remove: 'Remove the software', reimage: 'Reimage the device', block_policy: 'Add a block entry to the software policy' };
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const lc = (v) => String(v == null ? '' : v).toLowerCase().trim();
const s = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 200);
const reEsc = (x) => String(x).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const hid = (x) => crypto.createHash('sha256').update(String(x)).digest('hex');
const short = (h) => lc(h).split('.')[0];
const ms = (v) => { const t = typeof v === 'number' ? v : Date.parse(v || ''); return Number.isFinite(t) ? t : null; };

/* ---- the lists: the shipped file, with the administrator's additions and removals laid over it */
function effectiveLists(overrides) {
  const out = {};
  for (const k of Object.keys(LISTS)) {
    const o = (overrides && overrides[k]) || { add: [], remove: [] }, rm = new Set((o.remove || []).map(lc));
    if (k === 'impersonation') {
      const by = new Map(); for (const r of (SHIPPED.impersonation || []).concat(o.add || [])) if (r && r.product && !rm.has(lc(r.product))) by.set(lc(r.product), { product: r.product, starts: r.starts.map(lc), publishers: r.publishers.map(lc) });
      out[k] = [...by.values()];
    } else {
      const seen = new Set(); out[k] = [];
      for (const t of (SHIPPED[k] || []).concat(o.add || [])) { const x = lc(t); if (x && !rm.has(x) && !seen.has(x)) { seen.add(x); out[k].push(LISTS[k][0] === 'term' ? String(t).trim() : x); } }
    }
  }
  return out;
}
const wordRe = (terms) => (terms.length ? new RegExp('(?:^|[^a-z0-9])(' + terms.map((t) => reEsc(lc(t))).join('|') + ')(?=[^a-z0-9]|$)', 'i') : null);
function groupRe(terms) {
  if (!terms.length) return null;
  const a = '(' + terms.map((t) => reEsc(lc(t))).join('|') + ')';
  return new RegExp('(?:[[(]\\s*' + a + '\\s*[\\])]|(?:^|\\s)[-–]\\s*' + a + '(?=[^a-z0-9]|$)|(?:^|[^a-z0-9])by\\s+' + a + '(?=[^a-z0-9]|$)|(?:^|[^a-z0-9])' + a + '\\s+repack)', 'i');
}
function compile(L) {
  return { act: wordRe(L.activators), crack: wordRe(L.crack_markers), group: groupRe(L.release_groups), allow: wordRe(L.allow_phrases), threat: wordRe(L.threat_names.concat(L.activators)),
    imp: L.impersonation, processes: new Set(L.processes), hashes: new Set(L.hashes), kms: L.kms_domains, warez: L.warez_domains };
}
const startsAt = (name, st) => name.startsWith(st) && !/[a-z0-9]/.test(name.charAt(st.length));
/* one installed-software entry -> its indicators [{kind, matched, why}] (pure: tested with synthetic names) */
function classifySoftware(sw, C) {
  const name = lc(sw && sw.name), pub = lc(sw && sw.publisher), out = [];
  if (!name || (C.allow && C.allow.test(name))) return out;
  let m;
  if (C.act && (m = C.act.exec(name))) out.push({ kind: 'activator_installed', matched: m[1], why: '"' + s(sw.name, 120) + '" is installed - named like the activation tool "' + m[1] + '"' });
  else if (C.crack && (m = C.crack.exec(name))) out.push({ kind: 'crack_installed', matched: m[1], why: '"' + s(sw.name, 120) + '" is installed - its name carries the marker "' + m[1] + '"' });
  if (C.group && (m = C.group.exec(name))) out.push({ kind: 'release_group', matched: (m.slice(1).find(Boolean) || '').trim(), why: '"' + s(sw.name, 120) + '" carries the release-group tag "' + (m.slice(1).find(Boolean) || '').trim() + '"' });
  for (const r of C.imp) {
    if (!r.starts.some((st) => startsAt(name, st))) continue;
    if (!pub) out.push({ kind: 'impersonation_nopub', matched: r.product, why: '"' + s(sw.name, 120) + '" is installed with no publisher - ' + r.product + ' is published by ' + r.publishers.join(' / ') });
    else if (!r.publishers.some((p) => pub.includes(p))) out.push({ kind: 'impersonation', matched: r.product, why: '"' + s(sw.name, 120) + '" is installed from the publisher "' + s(sw.publisher, 80) + '" - ' + r.product + ' is published by ' + r.publishers.join(' / ') });
    break;
  }
  return out;
}
// the organisation's own KMS host: the same name, a sub-domain of it, or a bare host name on either side (kms01 = kms01.corp.example)
const isOrgKms = (h, org) => org.some((o) => h === o || h.endsWith('.' + o) || (!o.includes('.') && short(h) === o) || (!h.includes('.') && short(o) === h));
const onList = (d, list) => list.find((x) => d === x || d.endsWith('.' + x)) || null;
function recency(last, now) {
  if (last == null) return { f: 0.75, label: 'date unknown' };
  const d = Math.max(0, Math.floor((now - last) / DAY));
  return d <= 7 ? { f: 1, label: 'seen in the last 7 days' } : d <= 30 ? { f: 0.75, label: 'last seen ' + d + ' days ago' } : { f: 0.5, label: 'last seen ' + d + ' days ago' };
}
/* the explainable score of one device's OPEN findings: every point with its reason */
function scoreDevice(findings, now, rare) {
  const open = findings.filter((f) => f.status === 'open'), reasons = []; let sum = 0;
  for (const f of open) { const r = recency(f.last, now), pts = Math.max(1, Math.round(W[f.kind][0] * r.f)); sum += pts; reasons.push({ points: pts, why: f.why + ' (' + r.label + ')', source: FAMILY[W[f.kind][1]], finding: f.id }); }
  const fams = [...new Set(open.map((f) => W[f.kind][1]))], mult = fams.length >= 3 ? 1.5 : fams.length === 2 ? 1.25 : 1;
  if (mult > 1) { const extra = Math.round(sum * (mult - 1)); sum += extra; reasons.push({ points: extra, why: 'corroborated by ' + fams.length + ' independent sources (' + fams.map((x) => FAMILY[x]).join(', ') + ') x' + mult, source: 'corroboration' }); }
  let rb = 0; for (const x of rare || []) { if (rb >= 10) break; rb += 5; sum += 5; reasons.push({ points: 5, why: x, source: 'rarity (Software & Licences ML)' }); }
  const score = Math.min(100, sum);
  return { score, level: score >= 60 ? 'high' : score >= 30 ? 'medium' : score > 0 ? 'low' : 'none', reasons: reasons.sort((a, b) => b.points - a.points), sources: fams.map((x) => FAMILY[x]) };
}

function createSoftwarePiracy(app, opts = {}) {
  const now = opts.now || Date.now, store = app.store, L = app.log || { info() {}, warn() {}, every() {} };
  const C_ = (n) => store.collection(n);
  const iso = () => new Date(now()).toISOString();
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: (who && who.user) || SYS.user, role: (who && who.role) || 'system', ip: (who && who.ip) || '', action: 'software_piracy.' + action, target, detail }); };
  const person = (who, what) => { if (!who || !isHuman(who.user)) throw httpErr(403, 'a service or AI identity cannot ' + what + ': a person does'); };
  const settings = () => Object.assign({ org_kms_hosts: [], window_days: 7 }, C_('piracy_settings').get('settings') || {});
  const overrides = () => Object.fromEntries(C_('piracy_lists').all().map((x) => [x.id, x]));
  const lists = () => effectiveLists(overrides());
  const studio = () => (app.addons && app.addons.softwareStudio) || (studio.x = studio.x || require('./software-studio').createSoftwareStudio(app, { now }));
  const link = () => opts.siem || ((app.discovery && app.discovery.siem && typeof app.discovery.siem.call === 'function' && !(app.discovery.siem.configured && !app.discovery.siem.configured())) ? app.discovery.siem.call : null);

  async function siem(method, path, payload) {
    const call = link();
    if (!call) return { ok: false, error: 'IT Asset Management has no link to the SIEM (discovery.siem.secret_file is not set) - run the update so the link is configured' };
    try {
      const r = await call(method, path, SYS, payload);
      if (r && r.status === 200 && r.json && typeof r.json === 'object') return { ok: true, json: r.json };
      const st = r ? r.status : 0;
      L.every && L.every('piracy:' + path, 600000, 'warn', 'software piracy: the SIEM did not answer a source', { path, status: st });
      return { ok: false, error: st === 404 ? 'the SIEM does not have ' + path + ' yet - update the SIEM' : st === 403 ? 'the SIEM refused the analyst role for ' + path + ' - run the update (install/fix-siem-role.sh)' : 'the SIEM answered HTTP ' + st + ' for ' + path };
    } catch (e) {
      L.every && L.every('piracy:' + path, 600000, 'warn', 'software piracy: the SIEM is not reachable', { path, err: s(e.message, 200) });
      return { ok: false, error: 'the SIEM is not reachable: ' + s(e.message, 120) };
    }
  }

  /* ---- the scan: every source -> findings per device (with users; the view removes them for viewers) */
  async function compute() {
    const T = now(), Lx = lists(), C = compile(Lx), set = settings(), org = set.org_kms_hosts.map(lc);
    const all = C_('assets').all(), act = all.filter((a) => !CLOSED[a.status]);
    const byName = new Map(), byIp = new Map();
    for (const a of act) {
      for (const n of [a.name, a.hostname, a.fqdn]) if (n) { byName.set(lc(n), a); if (!byName.has(short(n))) byName.set(short(n), a); }
      for (const ip of [a.mgmt_ip, a.ip].concat(Array.isArray(a.ips) ? a.ips : [])) if (ip) byIp.set(lc(ip), a);
    }
    const resolve = (dev, kind) => { const d = lc(dev); if (!d) return null; const a = kind === 'ip' || IP4.test(d) ? byIp.get(d) || null : byName.get(d) || byName.get(short(d)) || null;
      if (a) return { key: a.id, name: a.name || a.id, asset: a };
      const key = (kind === 'ip' || IP4.test(d) ? 'ip:' : 'host:') + (d.length > 70 ? hid(d).slice(0, 20) : d); return { key, name: d, asset: null }; };
    const F = new Map(), devices = new Map();
    const dev = (r) => { let x = devices.get(r.key); if (!x) devices.set(r.key, x = { key: r.key, name: r.name, asset_id: r.asset ? r.asset.id : null, type: r.asset ? r.asset.type || null : null, site: r.asset ? r.asset.site || null : null, custodian: r.asset ? r.asset.custodian || r.asset.owner || null : null, in_register: !!r.asset }); return x; };
    function add(r, kind, subject, title, why, source, extra) {
      dev(r); const id = 'PI-' + hid(r.key + '|' + kind + '|' + lc(subject)).slice(0, 14);
      const cur = F.get(id), e = extra || {};
      if (cur) { cur.events += e.events || 0; cur.last = Math.max(cur.last || 0, e.last || 0) || cur.last; cur.users = [...new Set(cur.users.concat(e.users || []))].slice(0, 10); if (!cur.sources.includes(source)) cur.sources.push(source); return cur; }
      const f = { id, device_key: r.key, device: r.name, asset_id: r.asset ? r.asset.id : null, kind, family: W[kind][1], label: W[kind][2], subject: s(subject, 200), title: s(title, 200), why: s(why, 400), sources: [source],
        events: e.events || 0, last: e.last || null, users: (e.users || []).slice(0, 10), detail: e.detail || {} };
      F.set(id, f); return f;
    }
    // 1. installed software
    let reporting = 0;
    for (const a of act) {
      const sw = Array.isArray(a.software) ? a.software : []; if (sw.length) reporting++;
      const r = { key: a.id, name: a.name || a.id, asset: a };
      for (const x0 of sw) { const x = x0 && typeof x0 === 'object' ? x0 : { name: x0 }; for (const h of classifySoftware(x, C)) add(r, h.kind, productKey(x), s(x.name, 160), h.why, 'inventory', { last: ms(a.last_seen), detail: { software: s(x.name, 160), publisher: s(x.publisher, 120) || null, version: s(x.version, 60) || null, product_key: productKey(x), matched: h.matched } }); }
    }
    // 2. the SIEM's logs
    const L2 = { activators: Lx.activators, processes: Lx.processes, cmdline: Lx.cmdline_markers, hashes: Lx.hashes, threats: Lx.threat_names, kms_domains: Lx.kms_domains, warez_domains: Lx.warez_domains, web_categories: Lx.web_categories, download_markers: Lx.download_markers, hours: Math.min(720, Math.max(1, set.window_days * 24)) };
    const [ev, m365] = await Promise.all([siem('POST', '/piracy/evidence', L2), siem('GET', '/m365/security')]);
    const E = ev.ok ? ev.json : null, unverified = [];
    if (E) {
      for (const p of E.process || []) {
        const r = resolve(p.device, 'host'), base = { events: p.events, last: p.last, users: p.users, detail: { exe: p.exe, original_name: p.original_name, hash: p.hash, cmdline: s(p.cmdline, 300), event: p.source } };
        if (p.name_listed || p.hash_listed) add(r, 'activator_process', 'proc:' + p.exe, p.exe, p.exe + ' ran (' + (p.source === '4688' ? 'Windows 4688' : 'Sysmon 1') + (p.hash_listed ? ', hash on the list' : p.original_name && p.original_name !== p.exe ? ', original name ' + p.original_name : '') + ', ' + p.events + ' time(s))', 'process', base);
        for (const h of p.kms_hosts || []) {
          if (isOrgKms(h, org)) continue;
          if (org.length || onList(h, C.kms)) add(r, 'kms_foreign', 'kms:' + h, h, '"' + (p.cmdline_marker || 'slmgr') + '" pointed activation at the KMS host ' + h + (onList(h, C.kms) ? ' (a public KMS server)' : ' - not the organisation\'s'), 'process', base);
          else unverified.push({ device: r.name, host: h });
        }
        if (p.cmdline_marker && !(p.kms_hosts || []).length && !p.name_listed && !p.hash_listed) add(r, 'activator_process', 'cmd:' + p.cmdline_marker, p.cmdline_marker, 'a command line carries the activation-tool marker "' + p.cmdline_marker + '" (' + p.exe + ')', 'process', base);
      }
      for (const e of E.spp || []) {
        const r = resolve(e.device, 'host'), base = { events: e.events, last: e.last, detail: { event: e.code, provider: e.provider, error: e.error, sample: s(e.sample, 300) } };
        if (e.kind === 'kms_request') for (const h of e.kms_hosts || []) {
          if (isOrgKms(h, org)) continue;
          if (org.length || onList(h, C.kms)) add(r, 'kms_foreign', 'kms:' + h, h, 'Software Protection event ' + e.code + ': Windows / Office asked the KMS host ' + h + ' to activate' + (onList(h, C.kms) ? ' (a public KMS server)' : ' - not the organisation\'s'), 'spp', base);
          else unverified.push({ device: r.name, host: h });
        }
        if (e.kind === 'not_genuine') add(r, 'not_genuine', 'spp:' + e.code, 'event ' + e.code, 'a not-genuine / unlicensed-product event (' + (e.provider || 'Application log') + ' ' + e.code + ')', 'spp', base);
        if (e.kind === 'activation_failed') add(r, 'activation_failed', 'spp:' + e.code, 'event ' + e.code, 'activation failed (' + (e.provider || 'Software Protection') + ' ' + e.code + (e.error ? ', ' + e.error : '') + ')', 'spp', base);
      }
      for (const d of E.edr || []) {
        const r = resolve(d.device, 'host');
        add(r, 'edr', 'edr:' + lc(d.threat), d.threat, (d.vendor === 'defender' ? 'Microsoft Defender' : d.vendor === 'crowdstrike' ? 'CrowdStrike Falcon' : d.vendor) + ' detected "' + s(d.threat, 120) + '"' + (d.remediated ? ' (' + s(d.remediated, 40) + ')' : ''), 'edr', { events: d.events, last: d.last, users: d.users, detail: { vendor: d.vendor, classification: d.classification, process: s(d.process, 200), hash: d.hash } });
      }
      for (const d of E.dns || []) {
        const r = resolve(d.device, d.device_kind), kms = d.list === 'kms_domains';
        add(r, kms ? 'dns_kms' : 'dns_warez', 'dns:' + d.matched, d.matched, 'looked up ' + d.domain + (kms ? ' - a public KMS server' : ' - an activation / crack / warez site') + ' (' + d.events + ' quer' + (d.events === 1 ? 'y' : 'ies') + (d.blocked ? ', ' + d.blocked + ' blocked' : '') + ')', 'dns', { events: d.events, last: d.last, users: d.users, detail: { domain: d.domain } });
      }
      for (const w of E.web || []) {
        const r = resolve(w.device, 'ip');
        if (w.downloads) add(r, 'torrent_download', 'dl:' + w.site, w.site, 'downloaded a .torrent / keygen / crack file from ' + w.site + ' (' + w.downloads + ' request(s)' + (w.blocked ? ', ' + w.blocked + ' blocked' : '') + ')', 'web', { events: w.events, last: w.last, users: w.users, detail: { site: w.site, category: w.category, url: s(w.url, 300) } });
        else add(r, 'web_piracy', 'web:' + w.site, w.site, 'reached ' + (w.site || 'a site') + ' in the category "' + (w.category || w.app || 'P2P') + '" (' + w.events + ' request(s)' + (w.blocked ? ', ' + w.blocked + ' blocked' : '') + ')', 'web', { events: w.events, last: w.last, users: w.users, detail: { site: w.site, category: w.category, app: w.app } });
      }
    }
    // 3. CrowdStrike Falcon alerts IT Asset Management reads itself
    let falcon = null;
    try { falcon = app.addons && app.addons.falcon && typeof app.addons.falcon.view === 'function' ? await app.addons.falcon.view('operator') : null; } catch (e) { L.every && L.every('piracy:falcon', 600000, 'warn', 'software piracy: the Falcon view failed', { err: s(e.message, 200) }); }
    for (const a of (falcon && falcon.alerts) || []) {
      const text = [a.name, a.description, a.file, a.technique].join(' ');
      if (!C.threat || !C.threat.test(text) || !a.host) continue;
      add(resolve(a.host, 'host'), 'edr', 'edr:' + lc(a.name), a.name, 'CrowdStrike Falcon alert "' + s(a.name, 120) + '"' + (a.file ? ' on ' + s(a.file, 80) : '') + (a.disposition ? ' (' + s(a.disposition, 60) + ')' : ''), 'falcon', { events: 1, last: ms(a.created), users: a.user ? [lc(a.user)] : [], detail: { vendor: 'crowdstrike', severity: a.severity, status: a.status } });
    }
    // 4. Microsoft Defender alerts from Graph (a user, no device): attributed to the asset whose custodian / owner is that person
    const unattributed = [], M = m365.ok ? m365.json : null;
    for (const al of (M && M.alerts && Array.isArray(M.alerts.list) ? M.alerts.list : [])) {
      if (!C.threat || !C.threat.test(String(al.title || '') + ' ' + String(al.category || ''))) continue;
      const u = lc(al.user), local = u.split('@')[0];
      const hits = u ? act.filter((a) => [a.custodian, a.owner].some((p) => p && (lc(p) === u || lc(p) === local || lc(p).split('@')[0] === local))) : [];
      if (!hits.length) { unattributed.push({ title: s(al.title, 160), severity: al.severity, created: al.created, user: u || null }); continue; }
      for (const a of hits) add({ key: a.id, name: a.name || a.id, asset: a }, 'defender_alert', 'graph:' + lc(al.title), al.title, 'Microsoft Defender alert "' + s(al.title, 120) + '" for the custodian of this device', 'defender-graph', { events: 1, last: ms(al.created), users: u ? [u] : [], detail: { severity: al.severity, status: al.status, product: al.product } });
    }
    // marks, rarity, scores
    const marks = Object.fromEntries(C_('piracy_marks').all().map((m) => [m.id, m]));
    const findings = [...F.values()];
    for (const f of findings) { const m = marks[f.id]; f.status = m ? m.status : 'open'; f.mark = m ? { status: m.status, reason: m.reason, licence_id: m.licence_id || null, licence: m.licence || null, by: m.by, at: m.at } : null; }
    let SS = null; try { SS = studio().analyse('operator'); } catch (e) { L.every && L.every('piracy:studio', 600000, 'warn', 'software piracy: the Software & Licences analysis failed', { err: s(e.message, 200) }); }
    const rareOf = new Map(); for (const r of ((SS && SS.findings) || []).filter((x) => x.kind === 'rare')) for (const id of r.assets || []) rareOf.set(id + '|' + r.key, r.why);
    const out = [];
    for (const d of devices.values()) {
      const fs = findings.filter((f) => f.device_key === d.key);
      const rare = fs.filter((f) => f.status === 'open' && f.family === 'inventory' && rareOf.has(d.key + '|' + f.detail.product_key)).map((f) => '"' + f.title + '" is ' + rareOf.get(d.key + '|' + f.detail.product_key));
      out.push(Object.assign(d, scoreDevice(fs, T, rare), { findings: fs.length, open: fs.filter((f) => f.status === 'open').length, last: Math.max(0, ...fs.map((f) => f.last || 0)) || null, kinds: [...new Set(fs.filter((f) => f.status === 'open').map((f) => f.kind))] }));
    }
    out.sort((a, b) => b.score - a.score || b.open - a.open);
    // licence compliance (reused, never mixed with the indicators)
    const unl = ((SS && SS.findings) || []).filter((f) => f.kind === 'unlicensed').map((f) => ({ product: f.product, publisher: f.publisher, installs: f.installs, why: f.why, key: f.key }));
    const over = ((SS && SS.licences) || []).filter((l) => l.compliance === 'over').map((l) => ({ id: l.id, product: l.product, seats: l.seats, used: l.used, over_by: l.delta, true_up: l.true_up == null ? null : l.true_up }));
    // coverage: which evidence sources are connected, and what to enable
    const src = (E && E.sources) || {}, sx = (k) => src[k] || null, siemOk = !!E;
    const state = (x, down) => (down ? 'not connected' : x && x.events_7d > 0 ? 'connected' : 'no data');
    const coverage = [
      { key: 'inventory', label: 'Installed software (agents / imports)', state: reporting ? 'connected' : 'no data', detail: reporting + ' of ' + act.length + ' active assets report software', enable: 'Enrol the IT Asset Management agent on every computer (it reports installed software), or import software lists. Endpoint Central\'s own software inventory is not read by this platform.' },
      { key: 'process_4688', label: 'Process creation (Windows 4688)', state: !siemOk ? 'not connected' : sx('process_4688') && sx('process_4688').events_7d > 0 ? (sx('process_4688').with_cmdline ? 'connected' : 'partial') : 'no data', detail: sx('process_4688') ? sx('process_4688').events_7d + ' events from ' + sx('process_4688').hosts + ' host(s) in 7 days' + (sx('process_4688').with_cmdline ? '' : ' - no command lines') : null, enable: 'Group Policy: Advanced Audit Policy -> Detailed Tracking -> Audit Process Creation (Success), and Administrative Templates -> System -> Audit Process Creation -> "Include command line in process creation events". The agent forwards 4688.' },
      { key: 'process_sysmon', label: 'Process creation with hashes (Sysmon 1)', state: state(sx('process_sysmon'), !siemOk), detail: sx('process_sysmon') ? sx('process_sysmon').events_7d + ' events in 7 days' : null, enable: 'Install Sysmon with a configuration that logs process creation (event 1, with SHA256 hashes) and DNS queries (event 22); the agent forwards the Sysmon channel.' },
      { key: 'spp', label: 'Windows / Office activation (Software Protection events)', state: state(sx('spp'), !siemOk), detail: sx('spp') ? sx('spp').events_7d + ' events in 7 days' : null, enable: 'Add to the agent\'s Application channel the Microsoft-Windows-Security-SPP events 12288, 12289, 8198, 1003 and 1033 at every level (by default it forwards Application errors only), and set the organisation\'s KMS host below.' },
      { key: 'org_kms', label: 'The organisation\'s own KMS host', state: org.length ? 'set' : 'not set', detail: org.length ? org.join(', ') : (unverified.length ? unverified.length + ' activation(s) against a KMS host that cannot be judged until it is set' : null), enable: 'An administrator sets the KMS host(s) the organisation runs (Settings on this page): activation against any other host becomes an indicator.' },
      { key: 'defender_local', label: 'Microsoft Defender detections (Operational log)', state: state(sx('defender_local'), !siemOk), detail: sx('defender_local') ? sx('defender_local').events_7d + ' events in 7 days' : null, enable: 'The agent collects Microsoft-Windows-Windows Defender/Operational 1116 / 1117 by default - check the agent runs on the computers.' },
      { key: 'edr', label: 'EDR detections in the SIEM (CEF)', state: state(sx('edr'), !siemOk), detail: sx('edr') ? sx('edr').events_7d + ' events in 7 days' : null, enable: 'Forward CrowdStrike Falcon detections to the SIEM (Falcon SIEM connector, CEF).' },
      { key: 'falcon_api', label: 'CrowdStrike Falcon alerts (API)', state: falcon && falcon.at ? 'connected' : 'not connected', detail: falcon && falcon.at ? (falcon.alerts || []).length + ' alerts in the last reading' : null, enable: 'Connect CrowdStrike Falcon (Endpoint Security -> CrowdStrike) with the read-only API client.' },
      { key: 'defender_graph', label: 'Microsoft Defender alerts (Graph)', state: !M ? 'not connected' : M.configured && M.alerts ? 'connected' : 'no data', detail: M && M.alerts ? M.alerts.total + ' alerts read' : (m365.ok ? null : m365.error), enable: 'Grant SecurityAlert.Read.All to the SIEM\'s Microsoft 365 app (Connections & Setup).' },
      { key: 'dns', label: 'DNS logs', state: state(sx('dns'), !siemOk), detail: sx('dns') ? sx('dns').events_7d + ' queries in 7 days' : null, enable: 'Send DNS logs: FortiGate DNS-filter logs, Sysmon event 22, or the DNS servers\' analytic logs.' },
      { key: 'web', label: 'FortiGate web filter / application control', state: state(sx('web'), !siemOk), detail: sx('web') ? sx('web').events_7d + ' events in 7 days' : null, enable: 'Log FortiGate web-filter and application-control events to the SIEM (security profiles on the outbound rules).' },
    ];
    if (!siemOk) for (const c of coverage) if (c.state === 'not connected' && !c.detail && !['falcon_api', 'defender_graph'].includes(c.key)) c.detail = ev.error;
    const at = iso();
    verifyProposals(findings, devices, T);
    return { at, T, devices: out, findings, unattributed, unverified_kms: unverified.slice(0, 50), licensing: { unlicensed: unl, over, studio: !!SS }, coverage, siem: { ok: siemOk, error: siemOk ? null : ev.error, window_h: E ? E.window_h : null, unavailable: E ? E.unavailable : [] }, reporting, assets: act.length };
  }
  let cache = null, running = null;
  async function scan(force) {
    if (!force && cache && now() - cache.T < CACHE_MS) return cache;
    if (running) return running;
    running = compute().then((v) => { cache = v; return v; }).finally(() => { running = null; });
    return running;
  }
  const drop = () => { cache = null; };

  /* ---- the next scan verifies work a person marked done */
  function verifyProposals(findings, devices, T) {
    const col = C_('piracy_proposals');
    for (const p of col.all((x) => x.status === 'done')) {
      const doneAt = Date.parse(p.done_at), still = findings.filter((f) => p.finding_ids.includes(f.id));
      const d = devices.get(p.device_key), a = d && d.asset_id ? C_('assets').get(d.asset_id) : null;
      const fresh = still.filter((f) => (f.family === 'inventory' ? (ms(a && a.last_seen) || 0) > doneAt : (f.last || 0) > doneAt));
      let status = null, detail = null;
      if (!still.length) { status = 'verified'; detail = 'the next scan no longer sees the evidence'; }
      else if (fresh.length) { status = 'not_verified'; detail = 'still seen after the work: ' + fresh.map((f) => f.title).slice(0, 5).join(', '); }
      if (!status) continue;
      p.status = status; p.verified_at = new Date(T).toISOString(); p.verify_detail = detail; p.history = (p.history || []).concat([{ at: p.verified_at, by: SYS.user, what: status.replace('_', ' ') + ': ' + detail }]);
      col.put(p); audit(SYS, 'verify', p.id, { status, device: p.device_key, still: still.length });
    }
  }

  /* ---- what each role sees */
  const op = (role) => ['operator', 'admin'].includes(String(role || '').toLowerCase());
  function strip(f, named) { const o = Object.assign({}, f, { last: f.last ? new Date(f.last).toISOString() : null }); if (!named) { o.users_count = f.users.length; delete o.users; } return o; }
  async function view(who, force) {
    const v = await scan(force), named = op(who.role), T = now();
    const open = v.findings.filter((f) => f.status === 'open'), devOpen = (kinds) => new Set(open.filter((f) => kinds.includes(f.kind)).map((f) => f.device_key)).size;
    const props = C_('piracy_proposals').all().sort((a, b) => String(b.proposed_at).localeCompare(String(a.proposed_at)));
    const prodMap = new Map();
    for (const f of v.findings) { const k = f.family + '|' + lc(f.title); let p = prodMap.get(k); if (!p) prodMap.set(k, p = { title: f.title, family: FAMILY[f.family], kinds: new Set(), devices: new Set(), open: 0, closed: 0, last: 0 }); p.kinds.add(f.label); p.devices.add(f.device); if (f.status === 'open') p.open++; else p.closed++; p.last = Math.max(p.last, f.last || 0); }
    const over = v.licensing.over, unl = v.licensing.unlicensed;
    const out = {
      at: v.at, role: String(who.role || 'viewer'), named, costs_visible: named,
      kpis: { devices: v.devices.filter((d) => d.open).length, high: v.devices.filter((d) => d.level === 'high').length, medium: v.devices.filter((d) => d.level === 'medium').length,
        activators: devOpen(['activator_installed', 'activator_process', 'edr', 'defender_alert']), non_genuine: devOpen(['kms_foreign', 'not_genuine', 'activation_failed']), network: devOpen(['dns_kms', 'dns_warez', 'torrent_download', 'web_piracy']),
        unlicensed_installs: unl.reduce((n, x) => n + (x.installs || 0), 0) + over.reduce((n, l) => n + Math.max(0, l.over_by || 0), 0), unlicensed_products: unl.length, over_licences: over.length,
        cost_exposure: named ? Math.round(over.reduce((n, l) => n + (l.true_up || 0), 0) * 100) / 100 : undefined, proposals_waiting: props.filter((p) => p.status === 'proposed').length, assets_reporting: v.reporting, assets: v.assets },
      devices: v.devices.map((d) => { const o = Object.assign({}, d, { last: d.last ? new Date(d.last).toISOString() : null }); if (!named) delete o.custodian; return o; }),
      findings: v.findings.map((f) => strip(f, named)).sort((a, b) => (a.status === 'open' ? 0 : 1) - (b.status === 'open' ? 0 : 1) || W[b.kind][0] - W[a.kind][0]),
      products: [...prodMap.values()].map((p) => ({ title: p.title, family: p.family, kinds: [...p.kinds], devices: p.devices.size, device_names: [...p.devices].slice(0, 20), open: p.open, closed: p.closed, last: p.last ? new Date(p.last).toISOString() : null })).sort((a, b) => b.devices - a.devices || b.open - a.open),
      licensing: { unlicensed: unl, over: over.map((l) => (named ? l : Object.assign({}, l, { true_up: undefined }))), note: 'Licence compliance from Software & Licences: commercial software with no licence record, and licences with more installs than seats. Unlicensed or over-deployed - not a piracy indicator.' },
      unattributed: named ? v.unattributed : { hidden: true, count: v.unattributed.length }, unverified_kms: v.unverified_kms, coverage: v.coverage, siem: v.siem,
      proposals: props.map((p) => Object.assign({}, p, { mine: lc(p.proposed_by) === lc(who.user), can_decide: p.status === 'proposed' && lc(p.proposed_by) !== lc(who.user) && isHuman(who.user) })),
      settings: { org_kms_hosts: settings().org_kms_hosts, window_days: settings().window_days }, weights: Object.fromEntries(Object.entries(W).map(([k, x]) => [k, { points: x[0], source: FAMILY[x[1]], label: x[2] }])),
      actions: ACTIONS, ai: aiStatus(), note: 'Indicators for a person to review, not proof: each finding names its evidence. Nothing here runs on a computer or removes software - a person does the work, a different person approves it first.',
      age_s: Math.round((T - v.T) / 1000),
    };
    if (named && v.findings.some((f) => f.users.length) || named && v.unattributed.some((x) => x.user)) audit(who, 'read', 'software-piracy', { named: true, devices: out.devices.length, with_users: v.findings.filter((f) => f.users.length).length });
    return out;
  }
  async function device(who, key0) {
    const key = param(key0, 'key'), v = await scan(false), d = v.devices.find((x) => x.key === key);
    if (!d) throw httpErr(404, 'no device with piracy indicators has that key');
    const named = op(who.role), fs = v.findings.filter((f) => f.device_key === key).map((f) => strip(f, named)), by = {};
    for (const f of fs) for (const src of f.sources) (by[src] = by[src] || []).push(f);
    if (named && fs.some((f) => f.users && f.users.length)) audit(who, 'read.device', key, { named: true, findings: fs.length });
    return { device: Object.assign({}, d, { custodian: named ? d.custodian : undefined, last: d.last ? new Date(d.last).toISOString() : null }), by_source: by, findings: fs, proposals: C_('piracy_proposals').all((p) => p.device_key === key), named, note: 'Indicators for a person to review, not proof.' };
  }

  /* ---- marks: false positive / approved (legitimately licensed) */
  async function mark(id0, input, who) {
    person(who, 'mark a finding'); const id = param(id0, 'id');
    const b = body(input).oneOf('status', ['false_positive', 'approved', 'open'], { required: true }).str('reason', { max: 500 }).str('licence_id', { max: 80, id: true }).done();
    if (b.status !== 'open' && (!b.reason || b.reason.length < 5)) throw httpErr(400, 'reason: say why (5 characters or more)');
    let lic = null;
    if (b.status === 'approved') { if (!b.licence_id) throw httpErr(400, 'licence_id: an approved product needs its licence from the licence register'); lic = C_('licences').get(b.licence_id); if (!lic || lic.status === 'inactive') throw httpErr(400, 'licence_id: no active licence with that id in the licence register'); }
    const v = await scan(false), f = v.findings.find((x) => x.id === id); if (!f) throw httpErr(404, 'no such finding in the current scan');
    const col = C_('piracy_marks'), prev = col.get(id);
    if (b.status === 'open') { if (prev) col.remove(id); } else col.put({ id, status: b.status, reason: b.reason, licence_id: lic ? lic.id : null, licence: lic ? s(lic.product, 160) : null, device_key: f.device_key, kind: f.kind, subject: f.subject, by: who.user, role: who.role, at: iso() });
    audit(who, 'mark', id, { from: prev ? prev.status : 'open', to: b.status, reason: b.reason || null, licence_id: lic ? lic.id : null, device: f.device_key, kind: f.kind });
    drop(); return { id, status: b.status };
  }

  /* ---- proposals: a person proposes, a different person approves, a person does it, the next scan verifies */
  async function propose(input, who) {
    person(who, 'propose'); const b = body(input).str('device_key', { required: true, max: 80, id: true }).oneOf('action', Object.keys(ACTIONS), { required: true })
      .list('finding_ids', { required: true, max: 50, item: 'id', unique: true }).str('reason', { required: true, max: 500 }).done();
    if (b.reason.length < 5) throw httpErr(400, 'reason: say why (5 characters or more)');
    const v = await scan(false), d = v.devices.find((x) => x.key === b.device_key); if (!d) throw httpErr(404, 'device_key: no device with piracy indicators has that key');
    const fs = b.finding_ids.map((id) => v.findings.find((f) => f.id === id));
    fs.forEach((f, i) => { if (!f || f.device_key !== b.device_key) throw httpErr(400, `finding_ids[${i}] is not a finding of this device`); });
    if (b.action === 'block_policy' && !fs.some((f) => f.family === 'inventory')) throw httpErr(400, 'action: a block-policy entry needs an installed-software finding (the product to block)');
    const col = C_('piracy_proposals'), dup = col.all((p) => p.device_key === b.device_key && p.action === b.action && ['proposed', 'approved'].includes(p.status));
    if (dup.length) throw httpErr(409, 'this device already has an open ' + b.action + ' proposal (' + dup[0].id + ')');
    const id = 'PP-' + hid(b.device_key + iso() + Math.random()).slice(0, 10);
    const p = { id, device_key: b.device_key, device: d.name, asset_id: d.asset_id, action: b.action, action_label: ACTIONS[b.action], finding_ids: b.finding_ids, subjects: fs.map((f) => ({ id: f.id, title: f.title, kind: f.kind, product_key: f.detail.product_key || null })),
      reason: b.reason, status: 'proposed', proposed_by: who.user, proposed_role: who.role, proposed_at: iso(), history: [{ at: iso(), by: who.user, what: 'proposed: ' + ACTIONS[b.action] }] };
    col.put(p); audit(who, 'propose', id, { device: b.device_key, action: b.action, findings: b.finding_ids.length });
    return p;
  }
  function decide(id0, input, who) {
    const id = param(id0, 'id'); person(who, 'approve');
    const b = body(input).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 500 }).done();
    if (b.decision === 'rejected' && (!b.comment || b.comment.length < 5)) throw httpErr(400, 'comment: say why it is rejected');
    const col = C_('piracy_proposals'), p = col.get(id); if (!p) throw httpErr(404, 'no such proposal');
    if (p.status !== 'proposed') throw httpErr(409, 'the proposal is ' + p.status + ', not waiting for a decision');
    if (lc(p.proposed_by) === lc(who.user)) throw httpErr(403, 'four-eyes: the person who proposed it cannot decide it');
    p.status = b.decision; p.decided_by = who.user; p.decided_role = who.role; p.decided_at = iso(); p.comment = b.comment || null;
    p.history = (p.history || []).concat([{ at: p.decided_at, by: who.user, what: b.decision + (b.comment ? ': ' + b.comment : '') }]);
    col.put(p); audit(who, 'decide', id, { decision: b.decision, device: p.device_key, action: p.action, proposed_by: p.proposed_by }); return p;
  }
  function done(id0, input, who) {
    const id = param(id0, 'id'); person(who, 'record the work as done');
    const b = body(input).str('note', { required: true, max: 500 }).done(); if (b.note.length < 5) throw httpErr(400, 'note: say what was done and where (Endpoint Central, reimaged ...)');
    const col = C_('piracy_proposals'), p = col.get(id); if (!p) throw httpErr(404, 'no such proposal');
    if (p.status !== 'approved') throw httpErr(409, 'the proposal is ' + p.status + ' - it needs an approval first');
    const blocked = [];
    if (p.action === 'block_policy') for (const x of p.subjects) if (x.product_key) { studio().setPolicy({ key: x.product_key, status: 'blocked', reason: 'piracy indicator ' + x.title + ' - proposal ' + p.id }, who); blocked.push(x.product_key); }
    p.status = 'done'; p.done_by = who.user; p.done_at = iso(); p.note = b.note; p.policy_blocked = blocked;
    p.history = (p.history || []).concat([{ at: p.done_at, by: who.user, what: 'done: ' + b.note }]);
    col.put(p); audit(who, 'done', id, { device: p.device_key, action: p.action, policy_blocked: blocked.length }); drop(); return p;
  }

  /* ---- the lists and settings (administrators) */
  function listsView() { const ov = overrides(); return { lists: lists(), changes: Object.values(ov).map((x) => ({ list: x.id, add: x.add, remove: x.remove, by: x.by, at: x.at })), meta: Object.fromEntries(Object.entries(LISTS).map(([k, v]) => [k, { kind: v[0], label: v[1] }])), shipped_version: SHIPPED.version }; }
  function checkEntry(list, x, i, field) {
    const kind = LISTS[list][0], v = kind === 'term' ? String(x).trim() : lc(x);
    const ok = kind === 'term' ? TERM.test(v) : kind === 'exe' ? EXE.test(v) : kind === 'hash' ? HASH.test(v) : kind === 'host' ? HOST.test(v) : true;
    if (!ok) throw httpErr(400, `${field}[${i}] is not a valid ${kind === 'term' ? 'term (2-80 letters, digits, spaces and . _ + ( ) \' & : / ! -)' : kind === 'exe' ? 'process file name' : kind === 'hash' ? 'MD5 / SHA-1 / SHA-256 hash' : 'domain name'}`);
    return v;
  }
  function putLists(input, who) {
    person(who, 'change the indicator lists');
    const b = body(input).oneOf('list', Object.keys(LISTS), { required: true }).list('add', { max: 200, item: 'str', itemMax: 253, def: [] }).list('remove', { max: 200, item: 'str', itemMax: 253, def: [] })
      .list('rules', { max: 50, def: [] }).str('reason', { required: true, max: 300 }).done();
    if (b.reason.length < 5) throw httpErr(400, 'reason: say why the list changes');
    const rules = [];
    if (b.list === 'impersonation') {
      if (b.add.length) throw httpErr(400, 'add: the impersonation list takes rules[] ({product, starts[], publishers[]})');
      b.rules.forEach((r, i) => {
        if (!r || typeof r !== 'object' || Array.isArray(r)) throw httpErr(400, `rules[${i}] must be {product, starts[], publishers[]}`);
        const x = body(r).str('product', { required: true, min: 2, max: 80 }).list('starts', { required: true, max: 10, item: 'str', itemMax: 60 }).list('publishers', { required: true, max: 10, item: 'str', itemMax: 60 }).done();
        if (!TERM.test(x.product)) throw httpErr(400, `rules[${i}].product is not a valid product name`);
        for (const [k, l] of [['starts', x.starts], ['publishers', x.publishers]]) l.forEach((t, j) => { if (!TERM.test(t)) throw httpErr(400, `rules[${i}].${k}[${j}] is not valid text`); });
        rules.push({ product: x.product, starts: x.starts.map(lc), publishers: x.publishers.map(lc) });
      });
    } else if (b.rules.length) throw httpErr(400, 'rules: only the impersonation list takes rules');
    const add = b.add.map((x, i) => checkEntry(b.list, x, i, 'add')), rem = b.list === 'impersonation' ? b.remove.map((x, i) => { if (!TERM.test(x)) throw httpErr(400, `remove[${i}] is not a product name`); return lc(x); }) : b.remove.map((x, i) => lc(checkEntry(b.list, x, i, 'remove')));
    if (!add.length && !rem.length && !rules.length) throw httpErr(400, 'add: give at least one entry to add or remove');
    const col = C_('piracy_lists'), cur = col.get(b.list) || { id: b.list, add: [], remove: [] };
    const key = (x) => lc(x && x.product ? x.product : x);
    let A = cur.add.filter((x) => !rem.includes(key(x))), R = cur.remove.filter((x) => !add.map(lc).includes(lc(x)) && !rules.map((r) => lc(r.product)).includes(lc(x)));
    const shipped = (SHIPPED[b.list] || []).map(key);
    for (const x of rem) if (shipped.includes(x) && !R.includes(x)) R.push(x);
    for (const x of add.concat(rules)) if (!A.map(key).includes(key(x))) A.push(x);
    col.put({ id: b.list, add: A, remove: R, by: who.user, at: iso(), reason: b.reason });
    audit(who, 'lists', b.list, { added: add.concat(rules.map((r) => r.product)), removed: rem, reason: b.reason });
    drop(); return listsView();
  }
  function putSettings(input, who) {
    person(who, 'change the settings');
    const b = body(input).list('org_kms_hosts', { max: 20, item: 'str', itemMax: 253 }).int('window_days', { min: 1, max: 30 }).done();
    if (!('org_kms_hosts' in b) && !('window_days' in b)) throw httpErr(400, 'org_kms_hosts: give the KMS hosts or window_days');
    const cur = settings(), next = Object.assign({}, cur);
    if (b.org_kms_hosts) next.org_kms_hosts = [...new Set(b.org_kms_hosts.map((h, i) => { const x = lc(h); if (!HOST.test(x) && !IP4.test(x) && !/^[a-z0-9-]{1,63}$/.test(x)) throw httpErr(400, `org_kms_hosts[${i}] must be a host name or IP address`); return x; }))];
    if (b.window_days) next.window_days = b.window_days;
    C_('piracy_settings').put(Object.assign({ id: 'settings' }, next, { by: who.user, at: iso() }));
    audit(who, 'settings', 'settings', { from: { org_kms_hosts: cur.org_kms_hosts, window_days: cur.window_days }, to: { org_kms_hosts: next.org_kms_hosts, window_days: next.window_days } });
    drop(); return { org_kms_hosts: next.org_kms_hosts, window_days: next.window_days };
  }

  /* ---- AI: "Ask about software compliance" - one guarded call, no tools, it can only SUGGEST a proposal */
  const cfg = () => (app.config && app.config.piracy_ai) || {};
  let Ctor = null, loadError = '';
  const getKey = opts.getKey || (() => { try { return require('./secret-values').fileValue(process.env.SENTRA_ITAM_SECRETS || '/etc/sentra-itam/secrets.json', 'anthropic_api_key', app.config && app.config.discovery && app.config.discovery.vault_key_file)() || process.env.ANTHROPIC_API_KEY || ''; } catch (e) { return process.env.ANTHROPIC_API_KEY || ''; } });
  function loadSdk() {
    if (opts.sdk) return opts.sdk; if (Ctor) return Ctor;
    for (const p of [cfg().sdk_path, '@anthropic-ai/sdk', '/opt/sentra-itam/vendor/node_modules/@anthropic-ai/sdk', '/opt/sentra-siem/vendor/node_modules/@anthropic-ai/sdk', require('path').join(__dirname, 'ai-sdk-shim.js')].filter(Boolean)) {
      try { const m = require(p); Ctor = require('./ai-backend').wrap(m.Anthropic || m.default || m); return Ctor; } catch (e) { loadError = e.code === 'MODULE_NOT_FOUND' ? 'Anthropic SDK not installed (the update installs it)' : e.message; }
    }
    return null;
  }
  function aiStatus() {
    const model = cfg().model || MODEL;
    if (cfg().enabled === false) return { enabled: false, reason: 'the software compliance AI is switched off in config (piracy_ai.enabled)', model };
    let ok = false; try { ok = !!(app.settings && require('./ai-backend').allowed(app.settings.get())); } catch (e) { ok = false; }
    if (!ok) return { enabled: false, reason: 'external AI is not allowed in IT Asset Management settings (external_ai_allowed), or the AI engine is switched off (Platform Administration -> AI Engine)', model };
    if (!getKey()) return { enabled: false, reason: 'no Anthropic API key (sudo zyb-virt-ai --set-key - the same key)', model };
    if (!loadSdk()) return { enabled: false, reason: loadError || 'Anthropic SDK not installed', model };
    return { enabled: true, model };
  }
  const SYSTEM = 'You are the software compliance advisor for the IT team (IT Asset Management -> Pirated & unauthorised software). You read a summary of a piracy-indicator scan: '
    + 'devices with an explainable score and the reasons behind it, licence compliance (unlicensed / over-deployed - not piracy), and which evidence sources are connected. '
    + 'Every finding is an INDICATOR for a person to review, not proof - say so, and never accuse a person. Every claim must come from the summary; if something is not measured, say so. '
    + 'You cannot approve, remove, block, reimage or change anything, and nothing you write is carried out. If a device warrants action you may SUGGEST it on its own line exactly as: '
    + 'SUGGEST: <device key> | <remove|reimage|block_policy> | <one-line reason>. A person decides whether to raise it as a proposal and a DIFFERENT person approves it. Keep it under 350 words, no tables.';
  const SUG = /^\s*SUGGEST:\s*([A-Za-z0-9_.:-]{1,80})\s*\|\s*([a-z_]{1,20})\s*\|\s*(.{1,300})$/gm;
  async function ask(who, input) {
    person(who, 'ask the software compliance AI');
    const b = body(input || {}).str('question', { max: 600 }).done();
    if (b.question && b.question.length < 5) throw httpErr(400, 'question: ask a full question (5 characters or more), or leave it empty for the brief');
    const st = aiStatus(); if (!st.enabled) throw httpErr(424, st.reason);
    const v = await scan(false);
    // the facts: no user names (PDPL), no custodian; names of software and devices are untrusted data
    const facts = { kpis: { devices: v.devices.filter((d) => d.open).length, high: v.devices.filter((d) => d.level === 'high').length },
      devices: v.devices.filter((d) => d.open).slice(0, 25).map((d) => ({ key: d.key, name: s(d.name, 80), type: d.type, score: d.score, level: d.level, reasons: d.reasons.slice(0, 8).map((r) => r.points + ' pts: ' + s(r.why, 200)) })),
      licensing: { unlicensed: v.licensing.unlicensed.slice(0, 10).map((x) => ({ product: s(x.product, 100), installs: x.installs })), over: v.licensing.over.slice(0, 10).map((x) => ({ product: s(x.product, 100), seats: x.seats, used: x.used })) },
      coverage: v.coverage.map((c) => ({ source: c.label, state: c.state })) };
    const q = b.question || 'Brief the IT manager: 1. the headline 2. the devices to look at first and why 3. what is unlicensed or over-deployed (not piracy) 4. which evidence sources to enable.';
    const data = G.redactSecrets(JSON.stringify(facts)), flags = G.injectionSignals(q + ' ' + data);
    const budget = G.sharedBudget({ log: L, limits: () => ((app.config && app.config.ai) || {}).limits || {} });
    budget.admit(who.user, 'itam.software-piracy', q.length + data.length);
    const Anthropic = loadSdk(), client = new Anthropic({ apiKey: getKey(), timeout: (cfg().timeout_s || 120) * 1000, maxRetries: 2 });
    const usage = { input_tokens: 0, output_tokens: 0 }; let text = '', model = st.model;
    try {
      const resp = await client.messages.create({ model, max_tokens: 3000, thinking: { type: 'adaptive' }, system: SYSTEM + '\n\n' + G.UNTRUSTED_RULE,
        messages: [{ role: 'user', content: G.redactSecrets(q) + '\n\n' + G.untrusted('software-piracy-scan', data) }] });
      for (const k of Object.keys(usage)) usage[k] += (resp.usage && resp.usage[k]) || 0;
      model = resp.model || model;
      text = resp.stop_reason === 'refusal' ? 'The AI declined this request. Rephrase it as a software compliance question.' : (resp.content || []).filter((x) => x.type === 'text').map((x) => x.text).join('\n').trim();
    } catch (e) {
      if (e.status) throw e;
      L.every && L.every('piracy:ai', 600000, 'warn', 'software compliance AI call failed', { err: s(e.message, 200) });
      throw httpErr(424, 'the AI service did not answer: ' + s(e.message, 160));
    } finally { budget.record(who.user, 'itam.software-piracy', usage, flags); }
    // suggestions are checked in code: a device of this scan with open findings, an action on the fixed list - and nothing is created
    const suggestions = [], ignored = [];
    for (const m of text.matchAll(SUG)) {
      const d = v.devices.find((x) => x.key === m[1] && x.open), okAct = Object.prototype.hasOwnProperty.call(ACTIONS, m[2]);
      if (!d || !okAct || (m[2] === 'block_policy' && !v.findings.some((f) => f.device_key === d.key && f.family === 'inventory' && f.status === 'open'))) { ignored.push(s(m[1], 80) + ' | ' + s(m[2], 20)); continue; }
      if (suggestions.length < 10) suggestions.push({ device_key: d.key, device: d.name, action: m[2], action_label: ACTIONS[m[2]], reason: s(m[3], 300), finding_ids: v.findings.filter((f) => f.device_key === d.key && f.status === 'open').map((f) => f.id).slice(0, 50) });
    }
    const answer = G.redactSecrets(text.replace(SUG, '').trim());
    audit(who, 'ask', 'software-piracy', { custom_question: !!b.question, devices: facts.devices.length, suggestions: suggestions.length, ignored: ignored.length, tokens: usage.input_tokens + usage.output_tokens, injection_signals: flags.length });
    return { label: 'AI draft - verify; it cannot approve or change anything', answer, suggestions, ignored, model, usage, injection_signals: flags };
  }

  function start() {
    if (app.noTimers || opts.noTimer) return;
    // hourly: scan again so work marked done is verified without anyone opening the page
    const t = setInterval(guardOf(app, 'software-piracy.verify', () => scan(true)), 3600000); if (t.unref) t.unref();
  }
  return { scan, view, device, mark, propose, decide, done, listsView, putLists, putSettings, ask, aiStatus, start, drop };
}

function registerSoftwarePiracy(srv, app, X0) {
  const X = X0 && typeof X0.view === 'function' ? X0 : createSoftwarePiracy(app, X0 || {});
  const who = (ctx) => Object.assign({ ip: ctx.ip || '' }, ctx.who || {});
  const gate = (ctx) => { if (app.approveGate) app.approveGate(ctx, 'eng:desktop'); else { if (!isHuman(ctx.who && ctx.who.user)) throw httpErr(403, 'only a person approves'); ctx.need('admin'); } };
  srv.route('GET', '/software-piracy', (ctx) => { ctx.need('viewer'); return X.view(who(ctx), false); });
  srv.route('GET', '/software-piracy/devices/:key', (ctx) => { ctx.need('viewer'); return X.device(who(ctx), ctx.params.key); });
  srv.route('POST', '/software-piracy/scan', async (ctx) => { ctx.need('operator'); const v = await X.view(who(ctx), true); if (app.audit) app.audit({ by: ctx.who.user, role: ctx.who.role, ip: ctx.ip || '', action: 'software_piracy.scan', target: 'software-piracy', detail: { devices: v.devices.length } }); return v; });
  srv.route('POST', '/software-piracy/findings/:id/mark', (ctx) => { ctx.need('operator'); return X.mark(ctx.params.id, ctx.body, who(ctx)); });
  srv.route('POST', '/software-piracy/proposals', (ctx) => { ctx.need('operator'); return X.propose(ctx.body, who(ctx)); });
  srv.route('POST', '/software-piracy/proposals/:id/decide', (ctx) => { ctx.need('operator'); gate(ctx); return X.decide(ctx.params.id, ctx.body, who(ctx)); });
  srv.route('POST', '/software-piracy/proposals/:id/done', (ctx) => { ctx.need('operator'); return X.done(ctx.params.id, ctx.body, who(ctx)); });
  srv.route('GET', '/software-piracy/lists', (ctx) => { ctx.need('operator'); return X.listsView(); });
  srv.route('PUT', '/software-piracy/lists', (ctx) => { ctx.need('admin'); return X.putLists(ctx.body, who(ctx)); });
  srv.route('PUT', '/software-piracy/settings', (ctx) => { ctx.need('admin'); return X.putSettings(ctx.body, who(ctx)); });
  srv.route('POST', '/software-piracy/ask', (ctx) => { ctx.need('operator'); return X.ask(who(ctx), ctx.body); });
  return X;
}

module.exports = { createSoftwarePiracy, registerSoftwarePiracy, classifySoftware, compile, effectiveLists, scoreDevice, recency, W, LISTS, ACTIONS };
