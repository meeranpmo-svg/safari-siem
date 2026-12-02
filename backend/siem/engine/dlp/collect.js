// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * DLP collectors over the logs the SIEM ALREADY stores (ClickHouse siem.events) - read-only, every query tagged, bounded in time
 * (the window, default 24 h, and a 30-day baseline before it), LIMITed, values passed as parameters, never pasted into the SQL.
 * What each channel reads, and the fields the parsers really emit (checked in parse/*.js):
 *
 *   web     FortiGate (parse/fortigate.js, src_type fortigate): web-filter logs (category web, url, http_method, fields.catdesc) and
 *           application-control / traffic logs (fields.app, fields.appcat, fields.sentbyte, fields.hostname). An UPLOAD is a POST / PUT
 *           to a personal-cloud, webmail or AI category, an application signature named "...Upload" / "...Attachment", a known AI
 *           app (soc/shadow-ai.js catalogue: its domains and App-ID patterns) with a POST or data sent, or upload_mb+ sent to such a
 *           site; FortiGate DLP-sensor logs (fields.subtype dlp) too. FortiGate logs carry NO file content: these findings are
 *           destination + volume + behaviour, never a data type.
 *   email   Exchange Online message trace (parse/m365.js messageTrace: src_type m365, host exchange-mailflow, user = sender,
 *           target_user = recipient, fields.size, fields.subject ONLY when subjects are kept in clear). Outbound = a recipient
 *           outside the organisation's domains; personal webmail domains, large mail and the sender's own address elsewhere are flagged.
 *   sharing Office 365 unified audit log (parse/m365.js unified: host sharepoint / onedrive, event_code = Operation, the record's
 *           fields flattened): AnonymousLinkCreated / Updated, SharingInvitationCreated, SharingSet, AddedToSecureLink ... with
 *           TargetUserOrGroupName / Type, SourceFileName, SiteUrl, SensitivityLabelId; AnonymousLinkUsed; and Purview DLP rule
 *           matches (DLPRuleMatch: PolicyDetails - only the policy / rule / sensitive-information-type NAMES and counts are taken;
 *           any detected value in the record is dropped here).
 *   usb     Windows Security 6416 (a new external device recognised: fields.ClassName, DeviceDescription, CompatibleIds,
 *           SubjectUserName - the agent collects 6416 by default) and 4663 on a \Device\HarddiskVolume path with write access (what
 *           "Audit Removable Storage" logs - NOT collected by the agent by default); CrowdStrike Falcon device-control events where
 *           the CEF feed carries them (parse/cef-vendors.js: fields.edr_vendor crowdstrike, the event name in message / threat_name).
 *           parse/windows.js has no handler for 6416 / 4663 / 307: their EventData arrive as fields.<Name> and user is empty, so
 *           the person is SubjectUserName (machine accounts NAME$ and SYSTEM are not people).
 *   print   Microsoft-Windows-PrintService/Operational 307 (UserData DocumentPrinted flattened by the agent: Param2 document,
 *           Param3 user, Param4 computer, Param5 printer, Param7 bytes, Param8 pages) - the channel is off in Windows and not in
 *           the agent's default list: it has to be switched on and added.
 * Every channel also returns per-person DAILY history over the baseline for scoring.behaviour().
 */
const SA = require('../soc/shadow-ai');
const D = require('./detectors');

const DAY = 86400000;
const PERSONAL = ['gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'ymail.com', 'icloud.com', 'me.com', 'aol.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.net', 'mail.com', 'yandex.com', 'yandex.ru', 'zoho.com', 'tutanota.com'];
const OFF = "(toDayOfWeek(toTimeZone(ts, 'Asia/Riyadh')) IN (5, 6) OR toHour(toTimeZone(ts, 'Asia/Riyadh')) < 7 OR toHour(toTimeZone(ts, 'Asia/Riyadh')) >= 18)";
const DAYX = "toString(toDate(toTimeZone(ts, 'Asia/Riyadh')))";
const WIN = 'ts >= fromUnixTimestamp64Milli({f:Int64}) AND ts < fromUnixTimestamp64Milli({t:Int64})';
const BASE = 'ts >= fromUnixTimestamp64Milli({b:Int64}) AND ts < fromUnixTimestamp64Milli({f:Int64})';
// web
const WHO = "lower(if(user != '', user, src_ip))";
const HOSTX = "lower(replaceRegexpOne(if(url != '', splitByChar('/', replaceRegexpOne(url, '^[A-Za-z]+://', ''))[1], fields['hostname']), ':[0-9]+$', ''))";
const CAT = "lower(if(fields['catdesc'] != '', fields['catdesc'], fields['category']))";
const SENT = "toUInt64OrZero(fields['sentbyte'])";
const DEST_RX = '(file sharing|storage|web-based email|webmail|personal cloud|artificial intelligence|generative ai|genai)';
const APPDEST_RX = '(dropbox|wetransfer|mega|mediafire|box\\.|google\\.drive|gdrive|icloud|yandex|onedrive|pcloud|gmail|yahoo|outlook\\.com|hotmail|proton|chatgpt|openai|gemini|claude|anthropic|copilot|deepseek|perplexity|mistral|poe)';
const WEB_W = `src_type = 'fortigate' AND (
  (category = 'web' AND http_method IN ('POST', 'PUT') AND match(${CAT}, {drx:String}))
  OR match(lower(fields['app']), '(upload|attachment)')
  OR ((match(lower(fields['app']), {adx:String}) OR match(lower(fields['app']), {arx:String}) OR match(${HOSTX}, {hrx:String}) OR match(${CAT}, {drx:String})) AND (http_method IN ('POST', 'PUT') OR ${SENT} >= {minb:UInt64}))
  OR lower(fields['subtype']) = 'dlp')`;
const BLK = "(action = 'blocked' OR outcome = 'failure' OR lower(fields['action']) IN ('block', 'deny', 'blocked'))";
// endpoint
const SUBJ = "lower(if(user != '', user, fields['SubjectUserName']))";
const USB6416 = "src_type = 'windows' AND event_code = '6416' AND match(lower(concat(fields['ClassName'], ' ', fields['DeviceDescription'], ' ', fields['CompatibleIds'])), '(diskdrive|usbstor|mass storage|wpd|removable)')";
const USB4663 = "src_type = 'windows' AND event_code = '4663' AND startsWith(fields['ObjectName'], '\\\\Device\\\\HarddiskVolume') AND match(concat(fields['AccessList'], ' ', fields['AccessMask']), '(%%4417|%%4418|0x2$|0x4$|0x6$)')";
const FALCON = "fields['edr_vendor'] = 'crowdstrike' AND match(lower(concat(message, ' ', fields['threat_name'])), '(usb|device ?control|removable|dcusb|mass storage)')";
const PRINT = "src_type = 'windows' AND event_code = '307' AND match(lower(fields['channel']), 'printservice')";
const PWHO = "lower(if(fields['Param3'] != '', fields['Param3'], fields['SubjectUserName']))";

const lc = (s) => String(s == null ? '' : s).toLowerCase();
const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
const toMs = (v) => { if (typeof v === 'number') return v; const t = Date.parse(String(v || '').replace(' ', 'T') + (/[zZ+]/.test(String(v || '').slice(-6)) ? '' : 'Z')); return Number.isFinite(t) ? t : null; };
const domainOf = (a) => { const m = /@([^@\s>]+)>?$/.exec(lc(a)); return m ? m[1] : ''; };
const isPerson = (u) => { const x = lc(u).replace(/^.*\\/, ''); return !!x && !x.endsWith('$') && !/^(system|local service|network service|anonymous logon|-)$/.test(x); };
const isInternal = (d, internal) => !!d && internal.some((i) => d === i || d.endsWith('.' + i));
// the sender's own address elsewhere: a word of the local part (3+ letters) in the recipient's local part
const selfLike = (from, to) => { const a = lc(from).split('@')[0].split(/[._-]+/).filter((w) => w.length >= 3), b = lc(to).split('@')[0]; return a.length > 0 && a.some((w) => b.includes(w)); };

function destClass(site, cat, app) {
  const s = lc(site), c = lc(cat), a = lc(app);
  if (SA.appForHost(s, SA.CATALOG) || SA.appForName(a, SA.CATALOG) || /artificial intelligence|generative ai|genai/.test(c)) return 'ai_site';
  if (/web-based email|webmail/.test(c) || /gmail|yahoo|outlook\.com|hotmail|proton|attachment/.test(a)) return 'webmail';
  if (/file sharing|storage|personal cloud/.test(c) || /drive|dropbox|wetransfer|mega|mediafire|box|icloud|yandex|pcloud|upload/.test(a)) return 'personal_cloud';
  return null;
}
// rows [{who, d, ...}] → Map(who → [{day, volume, items, destinations, offhours}]) with the missing days as zero
function dailyOf(rows, from, days, pick) {
  const by = new Map();
  for (const r of rows || []) { const w = lc(r.who); if (!w) continue; const m = by.get(w) || by.set(w, new Map()).get(w); m.set(String(r.d), pick(r)); }
  const out = new Map(), d0 = from - days * DAY;
  for (const [w, m] of by) { const L = []; for (let i = 0; i < days; i++) { const k = new Date(d0 + i * DAY + 3 * 3600000).toISOString().slice(0, 10); L.push(m.get(k) || { volume: 0, items: 0, destinations: 0, offhours: 0 }); } out.set(w, L); }
  return out;
}

function createCollect({ ch, db = 'siem', now = Date.now, log } = {}) {
  const L = log || { warn() {} };
  const T = `${db}.events`;
  const q = (tag, sql, p) => ch.query(`/*q:dlp_${tag}*/ ` + sql, p, { readonly: true, timeout_ms: 45000 });
  const params = (o) => ({ f: { type: 'Int64', value: o.from }, t: { type: 'Int64', value: o.to }, b: { type: 'Int64', value: o.from - o.baseDays * DAY } });

  // which channels have any log at all in 7 days (the empty state says what to connect)
  async function sources(o) {
    if (!ch) return null;
    const rows = await q('sources', `SELECT multiIf(src_type = 'fortigate', 'web', src_type = 'm365' AND host = 'exchange-mailflow', 'email', src_type = 'm365' AND host IN ('sharepoint', 'onedrive'), 'sharing',
        src_type = 'windows' AND event_code = '307', 'print', 'usb') AS chan, count() AS n, max(ts) AS last_ts FROM ${T}
      WHERE ts >= fromUnixTimestamp64Milli({s7:Int64}) AND ((src_type = 'fortigate' AND (category = 'web' OR fields['app'] != '')) OR (src_type = 'm365' AND host IN ('exchange-mailflow', 'sharepoint', 'onedrive'))
        OR (src_type = 'windows' AND event_code IN ('6416', '4663', '307')) OR fields['edr_vendor'] = 'crowdstrike') GROUP BY chan LIMIT 10`, { s7: { type: 'Int64', value: o.to - 7 * DAY } });
    const out = {}; for (const r of rows) out[r.chan] = { events_7d: num(r.n), last: toMs(r.last_ts) }; return out;
  }

  async function web(o) {
    const p = Object.assign(params(o), { drx: { type: 'String', value: DEST_RX }, adx: { type: 'String', value: APPDEST_RX }, arx: { type: 'String', value: SA.appRegex(SA.CATALOG) || '^$' }, hrx: { type: 'String', value: SA.hostRegex(SA.CATALOG) }, minb: { type: 'UInt64', value: Math.round((o.uploadMb || 5) * 1048576) } });
    const [rows, hist, seen] = await Promise.all([
      q('web', `SELECT ${WHO} AS who, ${HOSTX} AS site, any(${CAT}) AS cat, any(fields['app']) AS app, count() AS n, countIf(${BLK}) AS blk, sum(${SENT}) AS up, countIf(${OFF}) AS ah,
          countIf(lower(fields['subtype']) = 'dlp') AS dlp, max(ts) AS last_ts FROM ${T} WHERE ${WIN} AND ${WEB_W} GROUP BY who, site ORDER BY up DESC LIMIT 5000`, p),
      q('web_hist', `SELECT ${WHO} AS who, ${DAYX} AS d, count() AS n, sum(${SENT}) AS up, uniqExact(${HOSTX}) AS dests, countIf(${OFF}) AS ah FROM ${T} WHERE ${BASE} AND ${WEB_W} GROUP BY who, d LIMIT 300000`, p),
      q('web_seen', `SELECT ${WHO} AS who, groupUniqArray(500)(${HOSTX}) AS sites FROM ${T} WHERE ${BASE} AND ${WEB_W} GROUP BY who LIMIT 50000`, p),
    ]);
    const known = new Map(seen.map((r) => [lc(r.who), new Set((r.sites || []).map(lc))]));
    const out = [];
    for (const r of rows) {
      const who = lc(r.who), site = lc(r.site), cls = destClass(site, r.cat, r.app) || (num(r.dlp) ? 'personal_cloud' : null);
      if (!who || !site || !cls) continue;
      out.push({ channel: 'web', source: 'fortigate', user: who, destination: site, dest_kind: cls, category: String(r.cat || '').slice(0, 80), app: String(r.app || '').slice(0, 80), exposure: [cls],
        volume: { bytes: num(r.up), items: num(r.n) }, blocked: num(r.blk) >= num(r.n), offhours: num(r.ah) * 2 >= num(r.n), last: toMs(r.last_ts), new_dest: known.has(who) && !known.get(who).has(site),
        evidence: [['events', num(r.n)], ['blocked', num(r.blk)], ['sent', num(r.up)], ['firewall DLP sensor matches', num(r.dlp)]].filter((x) => x[1]).map(([k, v]) => ({ k, v })) });
    }
    return { rows: out, daily: dailyOf(hist, o.from, o.baseDays, (r) => ({ volume: num(r.up), items: num(r.n), destinations: num(r.dests), offhours: num(r.n) ? num(r.ah) / num(r.n) : 0 })), known };
  }

  async function email(o) {
    const p = params(o);
    const MAIL = "src_type = 'm365' AND host = 'exchange-mailflow' AND action = 'mail-delivered' AND user != '' AND target_user != ''";
    const [rows, hist] = await Promise.all([
      q('mail', `SELECT user AS sender, target_user AS rcpt, count() AS n, sum(toUInt64OrZero(fields['size'])) AS bytes, countIf(${OFF}) AS ah, any(fields['subject']) AS subj, max(ts) AS last_ts
        FROM ${T} WHERE ${WIN} AND ${MAIL} GROUP BY sender, rcpt LIMIT 50000`, p),
      q('mail_hist', `SELECT user AS who, ${DAYX} AS d, count() AS n, sum(toUInt64OrZero(fields['size'])) AS bytes, uniqExact(splitByChar('@', target_user)[2]) AS dests, countIf(${OFF}) AS ah
        FROM ${T} WHERE ${BASE} AND ${MAIL} AND NOT has({dom:Array(String)}, splitByChar('@', target_user)[2]) GROUP BY who, d LIMIT 300000`, Object.assign({ dom: { type: 'Array(String)', value: o.internal.length ? o.internal : ['-'] } }, p)),
    ]);
    const internal = o.internal.length ? o.internal : [...new Set(rows.map((r) => domainOf(r.sender)).filter(Boolean))];
    const per = new Map();   // sender | recipient domain
    let outbound = 0;
    for (const r of rows) {
      const d = domainOf(r.rcpt); if (!d || isInternal(d, internal)) continue;
      outbound += num(r.n);
      const k = lc(r.sender) + '|' + d, x = per.get(k) || per.set(k, { sender: lc(r.sender), domain: d, n: 0, bytes: 0, ah: 0, rcpts: new Set(), self: false, subj: [], last: 0 }).get(k);
      x.n += num(r.n); x.bytes += num(r.bytes); x.ah += num(r.ah); x.rcpts.add(lc(r.rcpt)); if (selfLike(r.sender, r.rcpt)) x.self = true; if (r.subj && x.subj.length < 50) x.subj.push(String(r.subj)); x.last = Math.max(x.last, toMs(r.last_ts) || 0);
    }
    const out = [], personal = new Set(o.personal || PERSONAL), large = (o.largeMailMb || 10) * 1048576;
    for (const x of per.values()) {
      const pd = personal.has(x.domain), sc = x.subj.length ? D.scan(x.subj.join('\n'), { hasher: o.hasher, classify: false }) : null, typed = sc && sc.total > 0;
      if (!pd && x.bytes < large && !typed) continue;
      const ex = [pd ? 'personal_domain' : 'external'];
      out.push({ channel: 'email', source: 'exchange-message-trace', user: x.sender, destination: x.domain, dest_kind: pd ? 'personal_domain' : 'external', exposure: ex, types: sc ? sc.types : {}, labels: sc ? sc.labels : [],
        volume: { bytes: x.bytes, items: x.n }, offhours: x.ah * 2 >= x.n, last: x.last || null, self_address: x.self && pd,
        evidence: [{ k: 'messages', v: x.n }, { k: 'recipients at the domain', v: x.rcpts.size }, { k: 'size', v: x.bytes }].concat(x.self && pd ? [{ k: 'note', v: 'the recipient address looks like the sender\'s own (a personal mailbox)' }] : []).concat(x.subj.length ? [] : [{ k: 'subjects', v: 'hashed in the message trace (Exchange settings): not scanned' }]) });
    }
    return { rows: out, outbound, daily: dailyOf(hist, o.from, o.baseDays, (r) => ({ volume: num(r.bytes), items: num(r.n), destinations: num(r.dests), offhours: num(r.n) ? num(r.ah) / num(r.n) : 0 })) };
  }

  async function sharing(o) {
    const p = params(o);
    const SP = "src_type = 'm365' AND host IN ('sharepoint', 'onedrive')";
    const [rows, used, dlp] = await Promise.all([
      q('share', `SELECT user AS actor, event_code AS op, lower(fields['TargetUserOrGroupName']) AS target, lower(fields['TargetUserOrGroupType']) AS ttype, fields['SourceFileName'] AS fname, fields['SiteUrl'] AS site,
          fields['ObjectId'] AS obj, fields['SensitivityLabelId'] AS lbl, host AS wl, ${OFF} AS ah, ts AS at FROM ${T}
        WHERE ${WIN} AND ${SP} AND match(lower(event_code), '^(anonymouslinkcreated|anonymouslinkupdated|sharinginvitationcreated|sharingset|addedtosecurelink|securelinkcreated)$') ORDER BY at DESC LIMIT 5000`, p),
      q('share_used', `SELECT fields['SourceFileName'] AS fname, fields['SiteUrl'] AS site, count() AS uses FROM ${T} WHERE ${WIN} AND ${SP} AND lower(event_code) = 'anonymouslinkused' GROUP BY fname, site LIMIT 2000`, p),
      q('purview', `SELECT user AS actor, host AS wl, fields['PolicyDetails'] AS pd, if(fields['SharePointMetaData.FileName'] != '', fields['SharePointMetaData.FileName'], fields['ExchangeMetaData.Subject']) AS obj, ts AS at FROM ${T}
        WHERE ${WIN} AND src_type = 'm365' AND event_code = 'DLPRuleMatch' ORDER BY at DESC LIMIT 2000`, p),
    ]);
    const usedBy = new Map(used.map((r) => [lc(r.fname) + '|' + lc(r.site), num(r.uses)]));
    const internal = o.internal, personal = new Set(o.personal || PERSONAL), per = new Map();
    for (const r of rows) {
      const op = lc(r.op), target = lc(r.target), td = domainOf(target);
      const scope = /anonymous/.test(op) ? 'anyone_link' : (td && personal.has(td)) ? 'personal_domain' : (r.ttype === 'guest' || /#ext#/.test(target) || (td && internal.length && !isInternal(td, internal))) ? 'external' : null;
      if (!scope) continue;
      const k = lc(r.fname) + '|' + lc(r.site), x = per.get(k) || per.set(k, { actor: lc(r.actor), file: String(r.fname || ''), site: String(r.site || ''), obj: String(r.obj || ''), wl: lc(r.wl), scopes: new Set(), targets: new Set(), label: String(r.lbl || ''), ah: 0, n: 0, last: 0 }).get(k);
      x.scopes.add(scope); if (td) x.targets.add(td); x.n++; if (num(r.ah)) x.ah++; x.last = Math.max(x.last, toMs(r.at) || 0);
    }
    const out = [];
    for (const [k, x] of per) {
      const uses = usedBy.get(k) || 0;
      out.push({ channel: 'sharing', source: 'm365-audit', user: x.actor, destination: [...x.targets].slice(0, 3).join(', ') || (x.scopes.has('anyone_link') ? 'anyone with the link' : 'outside'), dest_kind: [...x.scopes][0],
        exposure: [...x.scopes], file: D.maskName(x.file), site: x.site.slice(0, 200), object: x.obj.slice(0, 300), workload: x.wl, label_id: /^[0-9a-f-]{36}$/i.test(x.label) ? x.label : '', offhours: x.ah * 2 >= x.n, last: x.last || null,
        volume: { items: 1 }, link_uses: uses, evidence: [{ k: 'sharing operations', v: x.n }].concat(uses ? [{ k: 'anonymous link used', v: uses }] : []) });
    }
    // Purview DLP rule matches (the policy, rule and information-type names; never a detected value)
    for (const r of dlp) {
      let det = []; try { det = JSON.parse(r.pd || '[]'); } catch (e) { det = []; /* not JSON: counted without the names */ }
      const types = {}, rules = [];
      for (const pd of Array.isArray(det) ? det : []) for (const ru of (pd && Array.isArray(pd.Rules) ? pd.Rules : [])) {
        rules.push(String(pd.PolicyName || '') + ' / ' + String(ru.RuleName || ''));
        const si = ru.ConditionsMatched && Array.isArray(ru.ConditionsMatched.SensitiveInformation) ? ru.ConditionsMatched.SensitiveInformation : [];
        for (const s of si) { const name = String(s.SensitiveInformationTypeName || 'sensitive information').slice(0, 80), key = 'purview:' + name.toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 40); const t = types[key] || (types[key] = { type: key, name, count: 0, masked: [], hashes: [], validated: true }); t.count += num(s.Count) || 1; }
      }
      out.push({ channel: /exchange/.test(lc(r.wl)) ? 'email' : 'sharing', source: 'purview-dlp', user: lc(r.actor), destination: 'Microsoft Purview DLP rule match', dest_kind: 'external', exposure: [], types, file: D.maskName(r.obj || ''), workload: lc(r.wl),
        last: toMs(r.at), volume: { items: 1 }, purview_rules: [...new Set(rules)].slice(0, 5), evidence: [{ k: 'Purview rules', v: [...new Set(rules)].slice(0, 3).join('; ') || 'not named' }] });
    }
    return { rows: out };
  }

  async function endpoint(o) {
    const p = params(o);
    const [usb, writes, falcon, prints, uh, ph] = await Promise.all([
      q('usb', `SELECT ${SUBJ} AS who, host AS dev, count() AS n, any(fields['DeviceDescription']) AS descr, countIf(${OFF}) AS ah, max(ts) AS last_ts FROM ${T} WHERE ${WIN} AND ${USB6416} GROUP BY who, dev LIMIT 5000`, p),
      q('usb_write', `SELECT ${SUBJ} AS who, host AS dev, count() AS n, groupUniqArray(20)(fields['ObjectName']) AS objs, countIf(${OFF}) AS ah, max(ts) AS last_ts FROM ${T} WHERE ${WIN} AND ${USB4663} GROUP BY who, dev LIMIT 5000`, p),
      q('falcon_dc', `SELECT lower(user) AS who, host AS dev, count() AS n, countIf(outcome = 'success' OR match(lower(message), 'block')) AS blk, any(fields['threat_name']) AS what, countIf(${OFF}) AS ah, max(ts) AS last_ts FROM ${T} WHERE ${WIN} AND ${FALCON} GROUP BY who, dev LIMIT 5000`, p),
      q('print', `SELECT ${PWHO} AS who, if(fields['Param4'] != '', lower(fields['Param4']), host) AS dev, count() AS n, sum(toUInt64OrZero(fields['Param8'])) AS pages, sum(toUInt64OrZero(fields['Param7'])) AS bytes,
          groupUniqArray(30)(fields['Param2']) AS docs, any(fields['Param5']) AS printer, countIf(${OFF}) AS ah, max(ts) AS last_ts FROM ${T} WHERE ${WIN} AND ${PRINT} GROUP BY who, dev LIMIT 5000`, p),
      q('usb_hist', `SELECT ${SUBJ} AS who, ${DAYX} AS d, count() AS n, countIf(${OFF}) AS ah FROM ${T} WHERE ${BASE} AND (${USB4663} OR ${USB6416}) GROUP BY who, d LIMIT 300000`, p),
      q('print_hist', `SELECT ${PWHO} AS who, ${DAYX} AS d, count() AS n, sum(toUInt64OrZero(fields['Param8'])) AS pages, countIf(${OFF}) AS ah FROM ${T} WHERE ${BASE} AND ${PRINT} GROUP BY who, d LIMIT 300000`, p),
    ]);
    const out = [], wk = new Set();
    for (const r of writes) {
      if (!isPerson(r.who)) continue; wk.add(lc(r.who) + '|' + lc(r.dev));
      const names = (r.objs || []).map((x) => String(x).split('\\').pop()), sc = D.scan(names.join('\n'), { hasher: o.hasher, classify: false }), cls = [...new Set(names.flatMap(D.nameClasses))];
      out.push({ channel: 'usb', source: 'windows-4663', user: lc(r.who).replace(/^.*\\/, ''), host: lc(r.dev), destination: 'removable drive', dest_kind: 'usb', exposure: ['usb'], types: sc.types, labels: sc.labels, name_classes: cls,
        files: names.slice(0, 5).map(D.maskName), volume: { items: num(r.n) }, offhours: num(r.ah) * 2 >= num(r.n), last: toMs(r.last_ts), evidence: [{ k: 'writes to a removable drive', v: num(r.n) }] });
    }
    for (const r of usb) {
      if (!isPerson(r.who) || wk.has(lc(r.who) + '|' + lc(r.dev))) continue;
      out.push({ channel: 'usb', source: 'windows-6416', user: lc(r.who).replace(/^.*\\/, ''), host: lc(r.dev), destination: String(r.descr || 'removable device').slice(0, 80), dest_kind: 'usb_connected', exposure: ['usb_connected'],
        volume: { items: num(r.n) }, offhours: num(r.ah) * 2 >= num(r.n), last: toMs(r.last_ts), evidence: [{ k: 'device connected', v: num(r.n) }, { k: 'note', v: 'a connection, not a copy: file writes need "Audit Removable Storage" (4663)' }] });
    }
    for (const r of falcon) {
      out.push({ channel: 'usb', source: 'crowdstrike-device-control', user: isPerson(r.who) ? lc(r.who) : '', host: lc(r.dev), destination: String(r.what || 'device control').slice(0, 80), dest_kind: 'usb', exposure: ['usb'],
        volume: { items: num(r.n) }, blocked: num(r.blk) >= num(r.n), offhours: num(r.ah) * 2 >= num(r.n), last: toMs(r.last_ts), evidence: [{ k: 'Falcon device-control events', v: num(r.n) }, { k: 'blocked', v: num(r.blk) }] });
    }
    for (const r of prints) {
      if (!isPerson(r.who)) continue;
      const docs = (r.docs || []).map(String), sc = D.scan(docs.join('\n'), { hasher: o.hasher, classify: false }), cls = [...new Set(docs.flatMap(D.nameClasses))];
      if (!sc.total && !cls.length && num(r.pages) < (o.printPages || 200)) continue;   // ordinary printing is not a finding
      out.push({ channel: 'print', source: 'windows-307', user: lc(r.who).replace(/^.*\\/, ''), host: lc(r.dev), destination: String(r.printer || 'printer').slice(0, 80), dest_kind: 'print', exposure: ['print'], types: sc.types, labels: sc.labels, name_classes: cls,
        files: docs.slice(0, 5).map(D.maskName), volume: { items: num(r.n), bytes: num(r.bytes), pages: num(r.pages) }, offhours: num(r.ah) * 2 >= num(r.n), last: toMs(r.last_ts), evidence: [{ k: 'print jobs', v: num(r.n) }, { k: 'pages', v: num(r.pages) }] });
    }
    return { rows: out, daily: { usb: dailyOf(uh, o.from, o.baseDays, (r) => ({ items: num(r.n), offhours: num(r.n) ? num(r.ah) / num(r.n) : 0 })), print: dailyOf(ph, o.from, o.baseDays, (r) => ({ items: num(r.pages), offhours: num(r.n) ? num(r.ah) / num(r.n) : 0 })) } };
  }

  return { sources, web, email, sharing, endpoint, log: L };
}

module.exports = { createCollect, destClass, dailyOf, selfLike, isPerson, PERSONAL, WEB_W, USB6416, USB4663, PRINT, FALCON };
