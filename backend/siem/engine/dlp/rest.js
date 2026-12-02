// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Data at rest - REUSES the discovery Data Security Posture is built on (IT Asset Management engine/data-posture.js and
 * dspm-files.js read the same two sources through GET /pii/files); nothing is scanned again here:
 *   SharePoint / OneDrive   collect/m365-files.js (deps.m365Files.data()): every file holding personal data or a secret, its kinds
 *                           and counts, and its sharing (anonymous / external / organization / none)
 *   file shares             the Windows agent's file-share scan (deps.piiShares.list(): host → settings.roots[].hits[] with kinds and
 *                           open = readable by Everyone / Authenticated Users)
 * Those scans count by pattern (pii/classify.js: a 10-digit number starting 1 / 2, SA + 22 digits, Luhn for cards) and keep only
 * counts - no value, so they cannot be checksum-validated here; the findings say "pattern match". A finding is a file that is BOTH
 * sensitive and exposed (an anyone / external link, or a share open to everyone); the rest are counted for the KPIs.
 * The drive and item ids of a SharePoint / OneDrive file are kept so an "anyone" link can be proposed for removal.
 */
const D = require('./detectors');

const KIND = { national_id: 'saudi_id', iqama: 'iqama', iban: 'iban', card: 'card', private_key: 'credential', api_key: 'credential', password: 'credential', secret_file: 'credential', mobile: 'personal_data', email: 'personal_data', health: 'personal_data', passport: 'personal_data', salary: 'hr_payroll', cv: 'personal_data' };
const NAMES = Object.assign({}, D.TYPES, { personal_data: 'Other personal data (mobile, e-mail, health, passport)' });

function typesOf(kinds, nameKinds) {
  const t = {};
  for (const [k, n] of Object.entries(kinds || {})) { const x = KIND[k]; if (!x) continue; const y = t[x] || (t[x] = { type: x, name: NAMES[x], count: 0, masked: [], hashes: [], validated: false }); y.count += Number(n) || 0; }
  for (const k of nameKinds || []) { const x = KIND[k]; if (x && !t[x]) t[x] = { type: x, name: NAMES[x], count: 1, masked: ['(from the file name)'], hashes: [], validated: false }; }
  return t;
}

function atRest({ sp, shares }) {
  const rows = [], kpi = { files: 0, exposed: 0, anyone: 0, external: 0, open_share: 0, sources: 0 };
  const srcs = sp && Array.isArray(sp.sources) ? sp.sources : [];
  for (const src of srcs) {
    kpi.sources++;
    const owner = /^OneDrive: /.test(String(src.label || '')) ? String(src.label).slice(10).toLowerCase() : '';
    for (const h of Array.isArray(src.hits) ? src.hits : []) {
      kpi.files++;
      const sh = String(h.shared || '');
      if (sh !== 'anonymous' && sh !== 'external') continue;
      kpi.exposed++; if (sh === 'anonymous') kpi.anyone++; else kpi.external++;
      rows.push({ channel: 'at_rest', source: src.kind === 'onedrive' ? 'onedrive-discovery' : 'sharepoint-discovery', user: owner, destination: sh === 'anonymous' ? 'anyone with the link' : 'people outside the organisation', dest_kind: sh === 'anonymous' ? 'anyone_link' : 'external',
        exposure: ['at_rest_link'].concat(sh === 'anonymous' ? ['anyone_link'] : []), types: typesOf(h.kinds, h.name_kinds), file: D.maskName(h.name), site: String(src.url || src.label || '').slice(0, 200), path: String(h.path || '').slice(0, 300),
        refs: { drive: String(h.drive || ''), item: String(h.id || '') }, last: Date.parse(h.modified || '') || null, volume: { items: 1, bytes: Number(h.size) || 0 }, name_classes: D.nameClasses(h.name), evidence: [{ k: 'found by', v: h.by === 'name' ? 'file name' : 'content' }] });
    }
  }
  const hosts = Array.isArray(shares) ? shares : [];
  for (const host of hosts) {
    kpi.sources++;
    for (const r of (host && host.settings && Array.isArray(host.settings.roots)) ? host.settings.roots : []) for (const h of Array.isArray(r.hits) ? r.hits : []) {
      kpi.files++;
      if (h.open !== true) continue;
      kpi.exposed++; kpi.open_share++;
      const name = String(h.p || '').split(/[\\/]/).pop();
      rows.push({ channel: 'at_rest', source: 'fileshare-scan', user: '', host: String(host.host || '').toLowerCase(), destination: 'share open to everyone', dest_kind: 'open_share', exposure: ['open_share'], types: typesOf(h.kinds, h.name_kinds),
        file: D.maskName(name), site: String(r.share || r.path || '').slice(0, 200), path: D.maskName(String(h.p || '')).slice(0, 300), last: Date.parse(h.modified || '') || null, volume: { items: 1, bytes: Number(h.size) || 0 }, name_classes: D.nameClasses(name),
        evidence: [{ k: 'found by', v: h.by === 'name' ? 'file name' : 'content' }] });
    }
  }
  return { rows, kpi, sharepoint: !!(sp && !sp.never && srcs.length), fileshares: hosts.length > 0 };
}

module.exports = { atRest, typesOf, KIND };
