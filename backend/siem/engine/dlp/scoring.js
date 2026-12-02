// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * DLP scoring - pure functions. Two parts, both explainable (every point listed with its reason):
 *
 *   behaviour(user, today, history, peers)   a per-user baseline, and a per-department one when the department is known.
 *                     Metrics per day: volume (bytes, or items where a source has no bytes), distinct destinations, the share of
 *                     activity outside Riyadh working hours, and destinations NEW for the person (not seen in their baseline).
 *                     Each metric is compared with the person's own days by a ROBUST z-score: (x - median) / (1.4826 x MAD), with a
 *                     floor on the spread so a person with a flat history is not flagged for one extra item (the same statistics as
 *                     the UEBA baselines, ueba/baseline.js). The department comparison is the same against the peers' values today.
 *                     → { z: {metric: z}, points, reasons[] } - at most 25 points.
 *   risk(finding, behaviour)                 0-100: what the data is (validated types weigh more than a pattern-only count), how
 *                     much, where it went (an "anyone" link, a personal mailbox / cloud, an AI site, a USB drive, a printer, a share
 *                     open to everyone), a classification marking or sensitive label, outside working hours, whether it was blocked
 *                     (it did not leave: points removed), plus the behaviour points. → { score, level, reasons: [{points, reason}] }
 *
 * These are indicators for a person to review, not proof that anyone did wrong (PDPL).
 */
const { median, mad, robustZ } = require('../ueba/baseline');

const TYPE_POINTS = { saudi_id: [6, 25], iqama: [6, 25], iban: [8, 22], card: [10, 25], credential: [20, 30], label: [10, 15], customer_records: [12, 12], hr_payroll: [15, 15], contract: [8, 8], source_code: [12, 12], personal_data: [4, 12],
  purview_alert: [25, 35], purview_match: [12, 25] };
const CHANNEL_POINTS = {
  anyone_link: [25, 'shared with an "anyone with the link" link'], personal_domain: [20, 'sent or shared to a personal mailbox / domain'], external: [12, 'sent or shared outside the organisation'],
  ai_site: [20, 'uploaded to an AI chat site'], personal_cloud: [18, 'uploaded to a personal cloud storage site'], webmail: [18, 'uploaded to a webmail site'],
  usb: [15, 'copied to a removable drive'], usb_connected: [5, 'a removable drive was connected'], print: [8, 'printed'], open_share: [15, 'on a file share open to everyone'], at_rest_link: [20, 'stored with an anyone / external link'],
};
const r1 = (x) => Math.round(x * 10) / 10;

function behaviour(today, history, peers) {
  const reasons = []; let points = 0; const z = {};
  const H = Array.isArray(history) ? history : [];
  const metric = (k, label, floor, unit) => {
    const x = Number(today && today[k]) || 0, series = H.map((d) => Number(d[k]) || 0);
    if (series.length < 7) return;
    const med = median(series), m = mad(series), zz = robustZ(x, med, m, floor);
    z[k] = r1(zz);
    if (zz >= 3 && x > med) { const p = Math.min(10, Math.round(zz)); points += p; reasons.push({ points: p, reason: `${label} ${fmt(x, unit)} today against a usual ${fmt(med, unit)} a day (robust z ${r1(zz)}, ${series.length} days)` }); }
  };
  metric('volume', 'volume', 5 * 1048576, 'bytes'); metric('items', 'items', 3, ''); metric('destinations', 'destinations', 2, ''); metric('offhours', 'share outside working hours', 0.15, '%');
  const nw = Number(today && today.new_destinations) || 0;
  if (nw && H.length >= 7) { const p = Math.min(8, 3 + nw); points += p; reasons.push({ points: p, reason: `${nw} destination(s) never used in the ${H.length} days before` }); }
  if (peers && Array.isArray(peers.values) && peers.values.length >= 5) {
    const x = Number(today && (today.volume || today.items)) || 0, v = peers.values.map(Number), med = median(v), zz = robustZ(x, med, mad(v), peers.floor || 1);
    z.department = r1(zz);
    if (zz >= 3 && x > med) { const p = Math.min(7, Math.round(zz)); points += p; reasons.push({ points: p, reason: `well above the ${peers.name || 'department'} today (robust z ${r1(zz)} against ${v.length} colleagues)` }); }
  }
  return { z, points: Math.min(25, points), reasons };
}
function fmt(x, unit) { if (unit === 'bytes') return x >= 1073741824 ? r1(x / 1073741824) + ' GB' : x >= 1048576 ? r1(x / 1048576) + ' MB' : Math.round(x / 1024) + ' KB'; if (unit === '%') return Math.round(x * 100) + '%'; return String(Math.round(x * 10) / 10); }

function risk(f, beh) {
  const reasons = []; let s = 0;
  const add = (p, r) => { if (p) { s += p; reasons.push({ points: p, reason: r }); } };
  for (const [k, x] of Object.entries(f.types || {})) {
    const tp = TYPE_POINTS[k] || (/^purview:/.test(k) ? TYPE_POINTS.purview_match : null); if (!tp || !x || !x.count) continue;
    const n = Number(x.count) || 0, validated = x.validated !== false, sevAdj = k === 'purview_alert' ? ({ high: 10, medium: 5, low: -10, informational: -15 }[x.severity] || 0) : 0, base = (validated ? tp[0] : Math.round(tp[0] / 2)) + sevAdj;
    const p = Math.min(tp[1], base + (n >= 100 ? 10 : n >= 10 ? 6 : n >= 3 ? 3 : 0));
    add(p, k === 'purview_alert' ? String(x.name) : `${n} ${x.name || k}${/^purview/.test(k) ? ' (Microsoft Purview)' : validated ? ' (checksum-validated)' : k === 'label' ? '' : ' (pattern match, not checksum-validated)'}`);
  }
  for (const c of f.classes || []) { const tp = TYPE_POINTS[c.class]; if (tp) add(Math.round(tp[0] * c.score), `looks like ${String(c.name || c.class).toLowerCase()} (classifier ${Math.round(c.score * 100)}%: ${(c.reasons || []).map((r) => r.feature).slice(0, 3).join(', ')})`); }
  for (const e of f.exposure || []) { const cp = CHANNEL_POINTS[e]; if (cp) add(cp[0], cp[1]); }
  const v = f.volume || {};
  if (v.bytes >= 1073741824) add(10, 'more than 1 GB'); else if (v.bytes >= 104857600) add(6, 'more than 100 MB'); else if (v.bytes >= 10485760) add(3, 'more than 10 MB');
  if (v.items >= 100) add(6, v.items + ' items'); else if (v.items >= 20) add(3, v.items + ' items');
  if (f.offhours) add(5, 'outside Riyadh working hours');
  if (beh && beh.points) for (const r of beh.reasons) add(r.points, r.reason);
  if (f.blocked) { const p = -Math.min(15, Math.round(s / 3)); s += p; reasons.push({ points: p, reason: 'blocked - the data did not leave' }); }
  const score = Math.max(0, Math.min(100, Math.round(s)));
  return { score, level: score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low', reasons };
}

module.exports = { behaviour, risk, TYPE_POINTS, CHANNEL_POINTS };
