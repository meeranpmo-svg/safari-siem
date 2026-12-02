// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Parsers for the read-only "display wlan ..." views of an H3C wireless controller (WX series, e.g. EWP-WX2880X, Comware 7 WLAN)
 * - pure functions, shared by h3c-wlan.js (the view) and tasks.js (the cw-wlan-* change templates' prechecks and verification).
 *
 * NOT YET VERIFIED AGAINST A REAL WX2880X. The formats are modelled on H3C's documented Comware 7 WLAN output and they vary by
 * release, so every parser reads tables by their HEADER NAMES (aliases per column, any order, extra columns ignored) and
 * "key : value" blocks by key names, and returns { rows, parsed, note }: parsed = false when it did not recognise the output
 * (the page then says "not parsed" and an administrator compares it with the raw read - nothing is guessed).
 *
 * Software versions (patch management): the controller's "display version" (Comware version and release, model) and each AP's
 * software version from "display wlan ap all verbose" - read by phrase / key names, same rule: unrecognised → "not parsed".
 *
 * Client rows (display wlan client verbose) are returned to the caller for COUNTING only: h3c-wlan.js aggregates them per AP,
 * radio, SSID, band and signal bucket and drops them - no client MAC, user name or IP is kept (PDPL).
 */
const clean = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, n || 120);
const num = (v) => { const m = /-?\d+(?:\.\d+)?/.exec(String(v == null ? '' : v)); return m ? Number(m[0]) : null; };
const ERR = /^\s*%\s*(?:Unrecognized|Incomplete|Wrong parameter|Too many|Ambiguous)|^\s*Error:/im;
const keyOf = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '');

// multi-word headers glued so a header splits into one token per column
const GLUE = [['AP name', 'AP_name'], ['Serial ID', 'Serial_ID'], ['Serial number', 'Serial_ID'], ['IP address', 'IP_address'], ['MAC address', 'MAC_address'], ['Radio ID', 'Radio_ID'],
  ['Max power', 'Max_power'], ['Tx power', 'Tx_power'], ['Channel usage', 'Channel_usage'], ['Neighbor AP', 'Neighbor_AP'], ['Neighbor name', 'Neighbor_AP'], ['AP group', 'AP_group'],
  ['Group name', 'AP_group'], ['Client number', 'Clients'], ['Online clients', 'Clients']];
function glue(line) { let s = line; for (const [a, b] of GLUE) s = s.replace(new RegExp(a.replace(/ /g, '\\s+'), 'gi'), b); return s; }

/* a whitespace table read by its header: aliases = { field: [header names...] }; a header line is the first with >= need fields */
function table(text, aliases, need) {
  const raw = String(text || '');
  if (!raw.trim()) return { rows: [], parsed: false, note: 'empty output' };
  if (ERR.test(raw)) return { rows: [], parsed: false, note: 'the controller refused the command: ' + clean((ERR.exec(raw) || [''])[0], 80) };
  const lines = raw.split(/\r?\n/);
  const want = Object.entries(aliases).map(([f, names]) => [f, names.map(keyOf)]);
  for (let i = 0; i < lines.length; i++) {
    const toks = glue(lines[i]).trim().split(/\s+/);
    const map = toks.map((t) => { const k = keyOf(t); const hit = want.find(([, names]) => names.includes(k)); return hit ? hit[0] : null; });
    if (map.filter(Boolean).length < (need || 2)) continue;
    const starts = []; { const g = glue(lines[i]); let pos = 0; for (const t of toks) { const at = g.indexOf(t, pos); starts.push(at); pos = at + t.length; } }
    const rows = [];
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j]; if (!l.trim() || /^[-=\s]+$/.test(l)) continue;
      if (/^\s*(Total|Number of|The number)/i.test(l)) continue;
      const v = l.trim().split(/\s+/);
      const row = {};
      if (v.length === toks.length) map.forEach((f, k) => { if (f) row[f] = v[k]; });
      else if (v.length > toks.length) {   // a free-text last column (description / SSID with spaces): the rest of the line
        map.forEach((f, k) => { if (f) row[f] = k === toks.length - 1 ? v.slice(k).join(' ') : v[k]; });
      } else {   // fewer values (an empty cell): read the columns at the header's positions
        map.forEach((f, k) => { if (!f) return; const a = starts[k], b = k + 1 < starts.length ? starts[k + 1] : undefined; const cell = l.slice(a, b).trim(); if (cell) row[f] = cell.split(/\s+/)[0]; });
      }
      if (Object.keys(row).length >= Math.min(2, need || 2)) rows.push(row);
    }
    return { rows, parsed: true, note: rows.length ? '' : 'no rows' };
  }
  return { rows: [], parsed: false, note: 'header not recognised (columns: ' + Object.keys(aliases).join(', ') + ')' };
}

/* "Key : value" blocks; a block starts at a line whose key is one of startKeys */
function blocks(text, startKeys) {
  const raw = String(text || '');
  if (!raw.trim()) return { rows: [], parsed: false, note: 'empty output' };
  if (ERR.test(raw)) return { rows: [], parsed: false, note: 'the controller refused the command: ' + clean((ERR.exec(raw) || [''])[0], 80) };
  const starts = startKeys.map(keyOf), out = []; let cur = null;
  for (const l of raw.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z][A-Za-z0-9 /()._-]{0,48}?)\s*:\s*(.*?)\s*$/.exec(l); if (!m) continue;
    const k = keyOf(m[1]);
    if (starts.includes(k)) { cur = {}; out.push(cur); }
    if (cur && !(k in cur)) cur[k] = m[2];
  }
  return out.length ? { rows: out, parsed: true, note: '' } : { rows: [], parsed: false, note: 'no "' + startKeys[0] + ' :" block found' };
}

const AP_STATE = (s) => { const x = String(s || '').toUpperCase(); if (/^R(\/|$)|^RUN/.test(x)) return 'up'; if (/^I(\/|$)|^IDLE|^DOWN/.test(x)) return 'down'; if (!x) return 'unknown'; return 'joining'; };
function bandOf(band, channel) {
  const b = String(band || '').toLowerCase();
  if (/6\s*g|6e/.test(b)) return '6 GHz';
  if (/5\s*g|802\.11a(?!x)|11a(?!x)|\bac\b|11ac|5ghz/.test(b)) return '5 GHz';
  if (/2\.4|24g|11b|11g|\bbgn?\b/.test(b)) return '2.4 GHz';
  const c = num(channel); if (c == null) return 'unknown';
  return c >= 1 && c <= 14 ? '2.4 GHz' : c >= 32 ? '5 GHz' : 'unknown';
}

function aps(text) {
  const t = table(text, { name: ['AP_name', 'APname', 'Name'], id: ['APID', 'ID'], state: ['State', 'Status'], model: ['Model'], serial: ['Serial_ID', 'SerialID', 'Serial'], group: ['AP_group', 'Group'] }, 3);
  t.rows = t.rows.filter((r) => r.name).map((r) => ({ name: clean(r.name, 64), id: r.id ? clean(r.id, 8) : '', state: AP_STATE(r.state), state_raw: clean(r.state, 12), model: clean(r.model, 40), serial: clean(r.serial, 40), group: clean(r.group, 32) }));
  return t;
}
function addresses(text) {
  const t = table(text, { name: ['AP_name', 'APname', 'Name'], ip: ['IP_address', 'IPaddress', 'IP', 'IPv4address'], mac: ['MAC_address', 'MACaddress', 'MAC'] }, 2);
  t.rows = t.rows.filter((r) => r.name).map((r) => ({ name: clean(r.name, 64), ip: /^\d{1,3}(\.\d{1,3}){3}$/.test(r.ip || '') ? r.ip : '', mac: clean(r.mac, 20) }));
  return t;
}
function radios(text) {
  const t = table(text, { ap: ['AP_name', 'APname', 'AP'], rid: ['RID', 'Radio_ID', 'Radio', 'RadioID'], band: ['Band', 'Mode', 'Type', 'Frequency'], state: ['State', 'Status', 'Radio_state'],
    channel: ['Channel', 'Chl', 'Ch'], width: ['BW', 'Bandwidth', 'Band-width', 'Width'], power: ['Power', 'Tx_power', 'TxPower', 'Max_power', 'Pwr'], clients: ['Clients', 'Client', 'Sta', 'Stations', 'Users'],
    util: ['Util', 'Usage', 'Channel_usage', 'ChlUtil', 'Chl-util', 'Utilization', 'CU'], noise: ['Noise', 'NF', 'Noise-floor'], retry: ['Retry', 'Retries', 'Retrans', 'RetryRatio'] }, 3);
  t.rows = t.rows.filter((r) => r.ap && r.rid != null).map((r) => {
    const ch = num(r.channel), st = String(r.state || '').toLowerCase();
    return { ap: clean(r.ap, 64), rid: num(r.rid), band: bandOf(r.band, ch), channel: ch, auto_channel: /auto|\(a\)/i.test(String(r.channel || '')), width: num(r.width), power: num(r.power),
      clients: num(r.clients), util_pct: num(r.util), noise_dbm: num(r.noise), retry_pct: num(r.retry),
      state: /down|disable|off/.test(st) ? 'down' : /up|enable|on|run/.test(st) ? 'up' : st ? clean(st, 12) : 'unknown' };
  });
  return t;
}
// client rows for counting only (see the header): the AP, radio, SSID, band and signal - identities are not returned
function clients(text) {
  const b = blocks(text, ['MAC address', 'MAC']);
  b.rows = b.rows.map((x) => {
    const rssi = num(x.rssi), snr = num(x.snr), rate = /(\d+(?:\.\d+)?)\s*\/\s*(\d+(?:\.\d+)?)/.exec(x.rxtxrate || x.txrxrate || x.rate || '');
    // H3C shows RSSI either as dBm (negative) or as dB above the noise floor (positive): kept apart, never mixed
    return { ap: clean(x.apname || x.ap, 64), rid: num(x.radioid || x.radio), ssid: clean(x.ssid, 32), band: bandOf(x.wirelessmode || x.mode || x.band, num(x.channel)),
      rssi_dbm: rssi != null && rssi < 0 ? rssi : null, snr_db: snr != null ? snr : rssi != null && rssi >= 0 ? rssi : null, rate_mbps: rate ? Math.round((Number(rate[1]) + Number(rate[2])) / 2) : num(x.txrate || x.rxrate) };
  }).filter((c) => c.ap);
  return b;
}
function templates(text) {
  const b = blocks(text, ['Service template name', 'Service template', 'Template name']);
  b.rows = b.rows.map((x) => ({ name: clean(x.servicetemplatename || x.servicetemplate || x.templatename, 63), ssid: clean(x.ssid, 32), vlan: num(x.vlanid || x.vlan),
    enabled: /enable/i.test(x.servicetemplatestatus || x.status || x.state || '') ? true : /disable/i.test(x.servicetemplatestatus || x.status || x.state || '') ? false : null,
    auth: clean(x.akmmode || x.authenticationmode || x.securityie || x.authmode || '', 40), band_steering: /enable/i.test(x.bandnavigation || x.bandsteering || '') ? true : /disable/i.test(x.bandnavigation || x.bandsteering || '') ? false : null,
    clients: num(x.clients || x.onlineclients) })).filter((t) => t.name);
  return b;
}
function neighbors(text) {
  const t = table(text, { ap: ['AP_name', 'APname', 'AP', 'Reporter'], rid: ['RID', 'Radio_ID', 'Radio'], neighbor: ['Neighbor_AP', 'NeighborAP', 'Neighbor', 'Nbr', 'Device'], bssid: ['BSSID', 'MAC_address', 'MAC'],
    channel: ['Channel', 'Chl', 'Ch'], rssi: ['RSSI', 'Signal', 'RSSI(dBm)'], type: ['Type', 'Status', 'Category', 'Class'], ssid: ['SSID'] }, 3);
  t.rows = t.rows.filter((r) => r.ap && (r.bssid || r.neighbor)).map((r) => {
    let rssi = num(r.rssi); if (rssi != null && rssi > 0) rssi = rssi - 95;   // dB above noise → dBm against a -95 dBm floor (the documented default)
    return { ap: clean(r.ap, 64), rid: num(r.rid), neighbor: clean(r.neighbor, 64), bssid: clean(r.bssid, 20), channel: num(r.channel), rssi_dbm: rssi, type: clean(r.type, 16).toLowerCase(), ssid: clean(r.ssid, 32) };
  });
  return t;
}

// a Comware release as one label: "7.1.064, Release 5435P03" / "Release 5435P03" / "R5435P03" → "R5435P03"; anything else → ''
function release(v) {
  const s = String(v == null ? '' : v).trim(), m = /Release\s+(\d{3,5})(P\d{1,3})?/i.exec(s) || /^R(\d{3,5})(P\d{1,3})?$/i.exec(s);
  return m ? 'R' + m[1] + (m[2] ? m[2].toUpperCase() : '') : '';
}
/* "display version" of the controller (Comware 7): the "Comware Software, Version x, Release y" line and the "<vendor> <model>
 * uptime is" line, read by those phrases. NOT YET VERIFIED against a real WX2880X: no such line → parsed false, nothing guessed. */
function version(text) {
  const raw = String(text || '');
  if (!raw.trim()) return { parsed: false, note: 'empty output', version: '', release: '', model: '' };
  if (ERR.test(raw)) return { parsed: false, note: 'the controller refused the command: ' + clean((ERR.exec(raw) || [''])[0], 80), version: '', release: '', model: '' };
  const v = /Comware\s+Software,\s*Version\s+([^\r\n]+)/i.exec(raw);
  if (!v) return { parsed: false, note: 'no "Comware Software, Version" line', version: '', release: '', model: '' };
  const model = (/^\s*(?:H3C|HPE|HP|New H3C)\s+(\S+)\s+uptime is/im.exec(raw) || [])[1] || '';
  return { parsed: true, note: '', version: clean(v[1], 60), release: release(v[1]), model: clean(model, 40) };
}
/* "display wlan ap all verbose": one "AP name : x" block per AP; its model and software version by key names (the boot and
 * hardware versions are not the software). A block without a software-version key is left out; none at all → parsed false. */
const SWKEYS = ['softwareversion', 'currentsoftwareversion', 'runningsoftwareversion', 'swversion', 'imageversion', 'apsoftwareversion', 'version'];
function apVersions(text) {
  const b = blocks(text, ['AP name', 'AP Name']);
  if (!b.parsed) return b;
  const rows = b.rows.map((x) => { const k = SWKEYS.find((y) => x[y]); return { name: clean(x.apname, 64), model: clean(x.model || x.apmodel, 40), version_raw: k ? clean(x[k], 60) : '', version: k ? (release(x[k]) || clean(x[k], 40)) : '' }; })
    .filter((r) => r.name && r.version);
  return rows.length ? { rows, parsed: true, note: '' } : { rows: [], parsed: false, note: 'no software version key in the AP blocks (keys looked for: Software version, Current software version, Version)' };
}

module.exports = { table, blocks, aps, addresses, radios, clients, templates, neighbors, version, apVersions, release, bandOf, num, clean, ERR };
