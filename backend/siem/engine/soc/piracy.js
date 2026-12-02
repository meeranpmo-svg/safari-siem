// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Pirated / cracked software - the LOG evidence ({P} = /api/soc). IT Asset Management's Pirated & Unauthorised Software page
 * (engine/software-piracy.js there) owns the curated indicator lists, the installed-software scan, the score and the four-eyes
 * proposals; it sends its CURRENT lists here and this module looks for them in the logs the SIEM already stores. Read-only: every
 * query is tagged, bounded in time (the window, default 7 days, at most 30), LIMITed, and every value travels as a parameter - a
 * list entry is escaped into a regular expression here, never pasted into the SQL. Answers are memoised 5 minutes per request.
 * What each source reads, and the fields the parsers really emit (checked in parse/*.js):
 *
 *   process   Windows Security 4688 (parse/windows.js: process = NewProcessName, cmdline = CommandLine - only when "Include command
 *             line in process creation events" is on; user = SubjectUserName) and Sysmon 1 (process = Image, hash = SHA256 / MD5 from
 *             Hashes, fields.original_file_name, cmdline). Matched: the image's file name against the activator / crack process list,
 *             fields.original_file_name (a renamed activator keeps it), the hash list, and command-line markers (KMS_VL_ALL, MAS,
 *             "slmgr /skms <host>", "ospp.vbs /sethst:<host>"). The /skms and /sethst host is returned so IT Asset Management can
 *             compare it with the organisation's own KMS host.
 *   spp       Software Protection Platform events in the Application log - provider Microsoft-Windows-Security-SPP (12288 a KMS
 *             activation request, 12289 the KMS answer, 8198 / 8200 activation failed, 1003 / 1033 licensing status) and Office's
 *             Office Software Protection Platform Service; plus Office "unlicensed product" / "product activation failed" text. The
 *             Windows parser has no handler for them: the KMS host is read from the message and the raw EventData the agent sends as
 *             fields.Data0 ... (unnamed <Data>), e.g. "kms.example.com:1688". The agent forwards only Application ERRORS by default
 *             (sentra-agent.ps1 Levels 1,2) - 12288 / 12289 are Information: the coverage says to add them.
 *   edr       EDR detections in the CEF feed (parse/cef-vendors.js: fields.edr_vendor, fields.threat_name, fields.threat_classification,
 *             host, process, hash, fields.remediated) - CrowdStrike Falcon names / categories such as "...KMS / Keygen / Crack" - and
 *             Microsoft Defender's own Operational log 1116 / 1117 (collected by the agent; fields "Threat Name", "Category Name",
 *             "Path", "Action Name" as raw EventData) - e.g. HackTool:Win32/AutoKMS, HackTool:Win32/Keygen.
 *   dns       any DNS query the parsers file (dns_query): FortiGate DNS filter (device = src_ip), Sysmon 22 (device = host), JSON DNS
 *             logs. Matched EXACTLY against the public-KMS and activation / warez domain lists (the name or a sub-domain of it).
 *   web       FortiGate web filter (category web, fields.catdesc / category, url) in a piracy / illegal-or-unethical / P2P category, a
 *             URL naming a .torrent / keygen / crack download, and application control in the P2P category (fields.app / appcat).
 *   sources   what reached the SIEM in 7 days per source (and whether 4688 carries command lines) - the page says what to enable.
 * PDPL: user names travel only to the analyst role and above (IT Asset Management calls as analyst and shows names to its operators
 * only); every read is audited. These are indicators for a person to review, not proof.
 *   POST {P}/piracy/evidence   analyst   {hours?, activators[], processes[], cmdline[], hashes[], threats[], kms_domains[],
 *                                         warez_domains[], web_categories[], download_markers[]}                       audited
 */
const crypto = require('node:crypto');
const { body: check } = require('../util/check');
const { wrap, audit, prefixOf, HttpError } = require('./routeutil');
const { createMemo, panels } = require('./qmemo');

const DAY = 86400000;
const TERM = /^[A-Za-z0-9 ._+()'&:\/!-]{2,80}$/, EXE = /^[A-Za-z0-9 ._()+-]{3,80}$/, HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;
const DOM = /^(?=.{3,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const SPP_PROV = '(security-spp|software protection|office software protection|osppsvc)';
const SPP_CODES = ['12288', '12289', '12290', '8198', '8200', '1003', '1033', '1013', '8209'];
const OFFICE_RX = '(unlicensed product|product activation failed|non-genuine|not genuine|counterfeit)';
const BLOCKED = "(action = 'blocked' OR outcome = 'failure' OR lower(fields['action']) IN ('block', 'deny', 'blocked'))";
const CAT = "lower(if(fields['catdesc'] != '', fields['catdesc'], fields['category']))";
const SITE = "lower(if(url != '', splitByChar('/', replaceRegexpOne(url, '^[A-Za-z]+://', ''))[1], fields['hostname']))";
const EXEOF = "lower(arrayElement(splitByChar('\\\\', replaceAll(process, '/', '\\\\')), -1))";
const PROC_W = "src_type = 'windows' AND (event_code = '4688' OR (event_code = '1' AND category = 'process'))";
// a pattern that never matches (an empty list must find nothing); no backslash, so it survives any parameter unescaping
const NEVER = 'a^';
const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
const lc = (s) => String(s == null ? '' : s).toLowerCase();
const toMs = (v) => { if (typeof v === 'number') return v; const t = Date.parse(String(v || '').replace(' ', 'T') + (/[zZ+]/.test(String(v || '').slice(-6)) ? '' : 'Z')); return Number.isFinite(t) ? t : null; };
const reEsc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// a word-bounded alternation of the terms (letters and digits around a term break it: "crack" never matches "crackdown")
const wordRx = (terms) => (terms.length ? '(^|[^a-z0-9])(' + terms.map((t) => reEsc(lc(t))).join('|') + ')([^a-z0-9]|$)' : NEVER);
const anyRx = (terms) => (terms.length ? '(' + terms.map((t) => reEsc(lc(t))).join('|') + ')' : NEVER);
const users = (a) => [...new Set((Array.isArray(a) ? a : []).map(lc).filter((u) => u && !u.endsWith('$') && !/^(system|local service|network service|-)$/.test(u)))].slice(0, 5);

// the KMS host named in an SPP event text or a command line ("kms.example.com:1688", "/skms kms.example.com", "/sethst:10.1.2.3")
function kmsHosts(text) {
  const out = new Set(), s = lc(text);
  for (const m of s.matchAll(/([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+|\d{1,3}(?:\.\d{1,3}){3}):1688\b/g)) out.add(m[1]);
  for (const m of s.matchAll(/(?:\/skms|\/sethst:|-skms)\s*["']?([a-z0-9][a-z0-9.-]*[a-z0-9])/g)) out.add(m[1]);
  return [...out].filter((h) => h.length <= 253).slice(0, 5);
}
const ERR = /0xc004[0-9a-f]{4}/i;

function options(b0) {
  const b = check(b0 || {})
    .int('hours', { min: 1, max: 720, def: 168 })
    .list('activators', { max: 300, item: 'str', itemMax: 80, def: [] }).list('processes', { max: 300, item: 'str', itemMax: 80, def: [] })
    .list('cmdline', { max: 200, item: 'str', itemMax: 80, def: [] }).list('hashes', { max: 500, item: 'str', itemMax: 64, def: [] })
    .list('threats', { max: 300, item: 'str', itemMax: 80, def: [] }).list('kms_domains', { max: 500, item: 'str', itemMax: 253, def: [] })
    .list('warez_domains', { max: 1000, item: 'str', itemMax: 253, def: [] }).list('web_categories', { max: 100, item: 'str', itemMax: 80, def: [] })
    .list('download_markers', { max: 100, item: 'str', itemMax: 80, def: [] }).done();
  const each = (k, re, what) => { b[k] = [...new Set(b[k].map((x) => lc(x).trim()))]; b[k].forEach((x, i) => { if (!re.test(x)) throw new HttpError(400, `${k}[${i}] is not ${what}`); }); };
  each('activators', TERM, 'a tool name'); each('processes', EXE, 'a process file name'); each('cmdline', TERM, 'a command-line marker'); each('hashes', HASH, 'an MD5 / SHA-1 / SHA-256 hash');
  each('threats', TERM, 'a detection name'); each('kms_domains', DOM, 'a domain name'); each('warez_domains', DOM, 'a domain name'); each('web_categories', TERM, 'a category name'); each('download_markers', TERM, 'a download marker');
  return b;
}

function createEvidence({ ch, db = 'siem', now = Date.now, log } = {}) {
  const L = log || { warn() {}, every() {} };
  const T = `${db}.events`;
  const memo = createMemo({ ttl: 300000, max: 50, now });
  const q = (tag, sql, p) => ch.query(`/*q:pir_${tag}*/ ` + sql, p, { readonly: true, timeout_ms: 45000 });

  async function read(o) {
    const to = now(), from = to - o.hours * 3600000;
    const P = { f: { type: 'Int64', value: from }, t: { type: 'Int64', value: to }, s7: { type: 'Int64', value: to - 7 * DAY } };
    // process names are matched whole (the file name equals an entry); the other lists word-bounded
    P.prx = { type: 'String', value: o.processes.length ? '^(' + o.processes.map(reEsc).join('|') + ')$' : NEVER };
    P.arx = { type: 'String', value: wordRx(o.activators) };
    P.crx = { type: 'String', value: o.cmdline.length ? anyRx(o.cmdline.concat(['/skms', '/sethst:'])) : '(/skms|/sethst:)' };
    P.hashes = { type: 'Array(String)', value: o.hashes.length ? o.hashes : ['-'] };
    P.trx = { type: 'String', value: wordRx(o.threats) };
    P.sppx = { type: 'String', value: SPP_PROV }; P.sppc = { type: 'Array(String)', value: SPP_CODES }; P.offx = { type: 'String', value: OFFICE_RX };
    P.doms = { type: 'Array(String)', value: [...new Set(o.kms_domains.concat(o.warez_domains))].length ? [...new Set(o.kms_domains.concat(o.warez_domains))] : ['-'] };
    P.wcx = { type: 'String', value: anyRx(o.web_categories) }; P.dlx = { type: 'String', value: anyRx(o.download_markers) };
    const WIN = 'ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64})';
    const DQ = "lower(dns_query)";
    const PN = await panels([
      ['sources', q('sources', `SELECT multiIf(${PROC_W} AND event_code = '4688', 'process_4688', ${PROC_W}, 'process_sysmon',
          src_type = 'windows' AND match(lower(fields['provider']), {sppx:String}), 'spp', src_type = 'windows' AND match(lower(fields['channel']), 'defender'), 'defender_local',
          fields['edr_vendor'] != '', 'edr', dns_query != '', 'dns', 'web') AS s, count() AS n, max(ts) AS last_ts, uniqExact(host) AS hosts, countIf(cmdline != '') AS with_cmd
        FROM ${T} WHERE ts >= fromUnixTimestamp64Milli({s7:Int64}) AND (${PROC_W} OR (src_type = 'windows' AND (match(lower(fields['provider']), {sppx:String}) OR match(lower(fields['channel']), 'defender')))
          OR fields['edr_vendor'] != '' OR dns_query != '' OR (src_type = 'fortigate' AND category = 'web')) GROUP BY s LIMIT 20`, P)],
      ['process', q('process', `SELECT lower(host) AS dev, ${EXEOF} AS exe, any(lower(fields['original_file_name'])) AS ofn, any(lower(hash)) AS h, any(substring(cmdline, 1, 400)) AS cmd,
          groupUniqArray(5)(user) AS who, count() AS n, max(ts) AS last_ts, any(event_code) AS code
        FROM ${T} WHERE ${WIN} AND ${PROC_W} AND (match(${EXEOF}, {prx:String}) OR match(lower(fields['original_file_name']), {prx:String}) OR has({hashes:Array(String)}, lower(hash))
          OR match(lower(cmdline), {crx:String}) OR match(lower(cmdline), {arx:String})) GROUP BY dev, exe LIMIT 5000`, P)],
      ['spp', q('spp', `SELECT lower(host) AS dev, event_code AS code, any(fields['provider']) AS prov, count() AS n, max(ts) AS last_ts,
          groupUniqArray(10)(substring(concat(message, ' ', arrayStringConcat(mapValues(fields), ' ')), 1, 1500)) AS texts
        FROM ${T} WHERE ${WIN} AND src_type = 'windows' AND ((match(lower(fields['provider']), {sppx:String}) AND has({sppc:Array(String)}, event_code)) OR match(lower(message), {offx:String}))
        GROUP BY dev, code LIMIT 5000`, P)],
      ['edr', q('edr', `SELECT lower(host) AS dev, multiIf(fields['threat_name'] != '', fields['threat_name'], fields['Threat Name'] != '', fields['Threat Name'], substring(message, 1, 200)) AS threat,
          if(fields['edr_vendor'] != '', fields['edr_vendor'], 'defender') AS vendor, any(fields['threat_classification']) AS cls, any(fields['Category Name']) AS cat, any(substring(if(process != '', process, fields['Path']), 1, 300)) AS proc,
          any(lower(hash)) AS h, any(if(fields['remediated'] != '', fields['remediated'], fields['Action Name'])) AS rem, groupUniqArray(5)(if(user != '', user, fields['Detection User'])) AS who, count() AS n, max(ts) AS last_ts
        FROM ${T} WHERE ${WIN} AND ((fields['edr_vendor'] != '' AND match(lower(concat(fields['threat_name'], ' ', fields['threat_classification'], ' ', message)), {trx:String}))
          OR (src_type = 'windows' AND match(lower(fields['channel']), 'defender') AND event_code IN ('1006', '1007', '1015', '1116', '1117') AND match(lower(fields['Threat Name']), {trx:String})))
        GROUP BY dev, threat, vendor LIMIT 5000`, P)],
      ['dns', q('dns', `SELECT if(src_type = 'windows' OR src_ip = '', lower(host), src_ip) AS dev, if(src_type = 'windows' OR src_ip = '', 'host', 'ip') AS dk, ${DQ} AS qn,
          groupUniqArray(5)(user) AS who, count() AS n, max(ts) AS last_ts, countIf(${BLOCKED}) AS blk
        FROM ${T} WHERE ${WIN} AND dns_query != '' AND arrayExists(x -> ${DQ} = x OR ${DQ} = concat(x, '.') OR endsWith(${DQ}, concat('.', x)) OR endsWith(${DQ}, concat('.', x, '.')), {doms:Array(String)})
        GROUP BY dev, dk, qn LIMIT 5000`, P)],
      ['web', q('web', `SELECT src_ip AS ip, lower(user) AS who, ${SITE} AS site, any(${CAT}) AS cat, any(fields['app']) AS appname, any(substring(url, 1, 300)) AS u, count() AS n, countIf(${BLOCKED}) AS blk, max(ts) AS last_ts,
          countIf(match(lower(url), {dlx:String})) AS dl
        FROM ${T} WHERE ${WIN} AND src_type = 'fortigate' AND ((category = 'web' AND (match(${CAT}, {wcx:String}) OR match(lower(url), {dlx:String})))
          OR lower(fields['appcat']) IN ('p2p', 'peer-to-peer') OR match(lower(fields['app']), '(bittorrent|utorrent|qbittorrent|emule|edonkey|gnutella|ares)'))
        GROUP BY ip, who, site LIMIT 5000`, P)],
    ]);
    const V = PN.values;
    const sources = {}; for (const r of V.sources || []) sources[r.s] = { events_7d: num(r.n), last: toMs(r.last_ts), hosts: num(r.hosts), with_cmdline: r.s === 'process_4688' ? num(r.with_cmd) : undefined };
    const process = (V.process || []).map((r) => {
      const cmd = String(r.cmd || ''), exe = lc(r.exe).split(/[\\/]/).pop(), hosts = kmsHosts(cmd);
      const marker = o.cmdline.find((m) => lc(cmd).includes(m)) || (hosts.length ? (/sethst/i.test(cmd) ? 'ospp.vbs /sethst' : 'slmgr /skms') : null);
      return { device: lc(r.dev), device_kind: 'host', exe, original_name: lc(r.ofn) || null, hash: lc(r.h) || null, hash_listed: !!r.h && o.hashes.includes(lc(r.h)), name_listed: o.processes.includes(exe) || (!!r.ofn && o.processes.includes(lc(r.ofn))),
        cmdline_marker: marker, kms_hosts: hosts, cmdline: cmd.slice(0, 400), users: users(r.who), events: num(r.n), last: toMs(r.last_ts), source: String(r.code) === '4688' ? '4688' : 'sysmon-1' };
    }).filter((x) => x.device && (x.name_listed || x.hash_listed || x.cmdline_marker));
    const spp = (V.spp || []).map((r) => {
      const texts = (r.texts || []).map(String), all = texts.join(' \n '), code = String(r.code);
      const hosts = kmsHosts(all), err = (ERR.exec(all) || [])[0] || null;
      const kind = /^1228[89]$/.test(code) && hosts.length ? 'kms_request' : new RegExp(OFFICE_RX, 'i').test(all) ? 'not_genuine' : (code === '8198' || code === '8200' || (code === '12289' && err)) ? 'activation_failed' : 'licensing_status';
      return { device: lc(r.dev), device_kind: 'host', code, provider: String(r.prov || '').slice(0, 80), kind, kms_hosts: hosts, error: err ? lc(err) : null, events: num(r.n), last: toMs(r.last_ts), sample: (texts[0] || '').slice(0, 300) };
    }).filter((x) => x.device);
    const edr = (V.edr || []).map((r) => ({ device: lc(r.dev), device_kind: 'host', threat: String(r.threat || '').slice(0, 200), vendor: lc(r.vendor), classification: String(r.cls || r.cat || '').slice(0, 120),
      process: String(r.proc || '').slice(0, 300), hash: lc(r.h) || null, remediated: String(r.rem || '').slice(0, 60), users: users(r.who), events: num(r.n), last: toMs(r.last_ts) })).filter((x) => x.device && x.threat);
    const kmsSet = new Set(o.kms_domains);
    const dns = (V.dns || []).map((r) => { const qn = lc(r.qn).replace(/\.$/, ''), hit = [...kmsSet].find((d) => qn === d || qn.endsWith('.' + d));
      return { device: lc(r.dev), device_kind: r.dk === 'ip' ? 'ip' : 'host', domain: qn, list: hit ? 'kms_domains' : 'warez_domains', matched: hit || o.warez_domains.find((d) => qn === d || qn.endsWith('.' + d)) || qn,
        users: users(r.who), events: num(r.n), blocked: num(r.blk), last: toMs(r.last_ts) }; }).filter((x) => x.device && x.domain);
    const web = (V.web || []).map((r) => ({ device: lc(r.ip), device_kind: 'ip', site: lc(r.site).slice(0, 253), category: String(r.cat || '').slice(0, 80), app: String(r.appname || '').slice(0, 80), url: String(r.u || '').slice(0, 300),
      downloads: num(r.dl), users: users([r.who]), events: num(r.n), blocked: num(r.blk), last: toMs(r.last_ts) })).filter((x) => x.device);
    const configured = Object.values(sources).some((x) => x.events_7d > 0);
    return { at: new Date(to).toISOString(), window_h: o.hours, configured, sources, process, spp, edr, dns, web, unavailable: PN.unavailable, errors: PN.errors,
      note: configured ? 'Indicators for a person to review, not proof.' : 'No process-creation, Software Protection, EDR, DNS or web-filter log has reached the SIEM in 7 days - see what to enable.' };
  }
  async function evidence(b0) {
    if (!ch) return { at: new Date(now()).toISOString(), configured: false, sources: {}, process: [], spp: [], edr: [], dns: [], web: [], unavailable: [], errors: [], note: 'The event store (ClickHouse) is not connected to this SIEM.' };
    const o = options(b0), key = crypto.createHash('sha256').update(JSON.stringify(o)).digest('hex').slice(0, 24);
    try { return await memo.get(key, () => read(o)); } catch (e) {
      L.every && L.every('piracy:evidence', 600000, 'warn', 'piracy evidence: the event store did not answer', { err: String(e.message).slice(0, 200) });
      throw new HttpError(503, 'the event store did not answer - try again in a minute');
    }
  }
  return { evidence, options };
}

function register(api, deps) {
  const P = prefixOf(deps);
  const db = (deps.config && deps.config.clickhouse && deps.config.clickhouse.database) || 'siem';
  const X = deps.piracyEvidence || createEvidence({ ch: deps.ch, db, now: deps.now, log: deps.log });
  // a read with a body (the lists are long): analyst and above - user names are in the answer (IT Asset Management shows them to its operators)
  api.route('POST', `${P}/piracy/evidence`, wrap(deps, 'analyst', async (ctx) => {
    const r = await X.evidence(ctx.body);
    audit(ctx, 'piracy.evidence.read', 'piracy', { window_h: r.window_h || null, process: r.process.length, spp: r.spp.length, edr: r.edr.length, dns: r.dns.length, web: r.web.length, named: true });
    return ctx.ok(r);
  }));
}

module.exports = { register, createEvidence, options, kmsHosts, wordRx };
