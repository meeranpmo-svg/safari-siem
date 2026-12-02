// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Photos of a screen or a document (the customer's optional channel). SOFTWARE CANNOT SEE A CAMERA: nothing here detects a photo,
 * and the page says so. What the platform offers is DETERRENCE and TRACEABILITY:
 *
 *   watermark   a per-user trace code - HMAC-SHA256(the installation's own key, user | YYYY-MM), 8 characters in base32, shown as
 *               XXXX-XXXX - to print in a visible watermark on sensitive documents and screens, so a leaked photo that shows it can be
 *               traced to one account and month. No list of codes is stored: trace() recomputes the codes of the people the platform
 *               knows (Microsoft 365 users, people in findings) for this and the 12 months before and says whose it is (operators,
 *               audited). A watermark is a PROPOSAL a different person approves; a person applies it - in Microsoft Purview a
 *               sensitivity label's dynamic watermark (${Consumer.PrincipalName}, ${Device.DateTime}) does the same for Office files.
 *               The platform applies nothing.
 *   mdm         Intune posture (Graph, read-only, dlp.intune_camera): managed iOS / Android phones (the Microsoft 365 sync), the
 *               device-configuration profiles that block the camera (cameraBlocked) or the Android WORK-PROFILE camera
 *               (workProfileBlockCamera) and the groups they are assigned to, against the groups an administrator names as secure
 *               areas (dlp.secure_area_groups). IT Asset Management's engine/mdm.js serves the leaver-device wipe (ManageEngine MDM
 *               Plus or Intune) and exposes no camera policy, so this reads Intune directly; ManageEngine MDM camera policies are
 *               not read.
 */
const crypto = require('node:crypto');

const B32 = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';   // no 0 / O / 1 / I: a code read off a photo is not misread
function code(key, user, month) {
  const h = crypto.createHmac('sha256', key).update(String(user || '').trim().toLowerCase() + '|' + month).digest();
  let out = ''; for (let i = 0; i < 8; i++) out += B32[h[i] % 32];
  return out.slice(0, 4) + '-' + out.slice(4);
}
const monthOf = (ms) => new Date(ms).toISOString().slice(0, 7);
function months(now, n) { const out = [], d = new Date(now); for (let i = 0; i <= n; i++) { out.push(new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1)).toISOString().slice(0, 7)); } return out; }
const norm = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/O/g, '0').replace(/I/g, '1');
function trace(key, raw, users, now) {
  const want = norm(raw); if (want.length !== 8) return null;
  for (const m of months(now, 12)) for (const u of users) if (norm(code(key, u, m)) === want) return { user: u, month: m };
  return null;
}
function template(o) {
  const org = String(o.org || '').slice(0, 60);
  return { visible_text: `${org} · ${o.marking || 'CONFIDENTIAL'} · {trace code} · {date}`, purview_dynamic: `${org} · ${o.marking || 'CONFIDENTIAL'} · \${Consumer.PrincipalName} · \${Device.DateTime}`,
    note: 'A visible watermark deters and lets a leaked photo be traced; it does not stop a photo. The trace code identifies an account and a month, not who held the camera.' };
}

function posture({ intune, configs, secureGroups, intuneRead }) {
  const devs = Array.isArray(intune) ? intune : [], phones = devs.filter((d) => /ios|ipados|android/i.test(String(d.os || '')));
  const P = { managed_phones: phones.length, ios: phones.filter((d) => /ios|ipados/i.test(d.os)).length, android: phones.filter((d) => /android/i.test(d.os)).length, noncompliant: phones.filter((d) => /noncompliant/i.test(String(d.compliance || ''))).length };
  const findings = [], groups = (secureGroups || []).map((g) => String(g).toLowerCase());
  const C = Array.isArray(configs) ? configs : null;
  if (!devs.length) findings.push({ severity: 'info', title: 'No managed phones known', why: 'The Microsoft 365 sync has no Intune device list.', fix: 'Grant DeviceManagementManagedDevices.Read.All to the read app (Microsoft 365 settings).' });
  if (C === null) findings.push({ severity: 'info', title: 'Camera policies not read', why: intuneRead || 'dlp.intune_camera is off.', fix: 'Grant DeviceManagementConfiguration.Read.All to the read app and switch "Read Intune camera policies" on in the DLP settings.' });
  else {
    const blockIos = C.filter((x) => x.platform === 'iOS' && x.camera_blocked), blockWp = C.filter((x) => /work profile/.test(x.platform) && x.work_profile_camera_blocked), blockAnd = C.filter((x) => x.platform === 'Android' && x.camera_blocked);
    if (P.ios && !blockIos.length) findings.push({ severity: 'medium', title: 'No iOS profile blocks the camera', why: `${P.ios} managed iPhone / iPad; no device-restriction profile sets cameraBlocked.`, fix: 'If staff in secure areas use managed iPhones, assign an iOS device-restrictions profile with "Block camera" to that group.' });
    if (P.android && !blockWp.length && !blockAnd.length) findings.push({ severity: 'medium', title: 'No Android profile blocks the (work-profile) camera', why: `${P.android} managed Android phone(s); no profile sets workProfileBlockCamera or cameraBlocked.`, fix: 'Android Enterprise work profile: device restrictions → Work profile settings → Block camera, assigned to the secure-area group.' });
    if (!groups.length) findings.push({ severity: 'low', title: 'Secure-area groups not named', why: 'Without the Entra ID groups of people who work in secure areas, the platform cannot say whether they are covered.', fix: 'Name them in the DLP settings (administrators).' });
    for (const g of groups) {
      const cover = C.filter((x) => (x.camera_blocked || x.work_profile_camera_blocked) && (x.groups.includes(g) || x.groups.includes('all')));
      if (!cover.length) findings.push({ severity: 'high', title: 'A secure-area group has the camera allowed', why: `Group ${g}: no camera-blocking profile is assigned to it.`, fix: 'Assign a device-restriction profile that blocks the camera (or the work-profile camera) to this group.' });
    }
  }
  return { phones: P, policies: C, secure_area_groups: groups, findings,
    note: 'Deterrence and traceability, not detection: no software can see a camera. Managed phones with the camera blocked in secure areas, and visible per-user watermarks on sensitive documents, reduce and trace photo leaks.' };
}

module.exports = { code, trace, months, monthOf, template, posture, norm };
