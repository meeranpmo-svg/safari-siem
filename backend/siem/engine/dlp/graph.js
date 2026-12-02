// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Microsoft Graph for DLP - the SAME read-only app registration as the rest of Microsoft 365 (secrets.m365, collect/m365-graph.js
 * credsOf) and a FIXED list of GET calls (READ below - the only paths this module can send with the read app):
 *   purview alerts   /v1.0/security/alerts_v2?$filter=serviceSource eq 'microsoftDataLossPrevention' and createdDateTime ge <t>
 *                                                                           SecurityAlert.Read.All
 *   labels           /beta/security/informationProtection/sensitivityLabels  InformationProtectionPolicy.Read.All (label id → name)
 *   item sharing     /v1.0/drives/{drive}/items/{item}/permissions          Sites.Read.All / Files.Read.All (already asked for by
 *                                                                           the SharePoint discovery) - which links are "anyone"
 *   user             /v1.0/users/{upn}?$select=id,userPrincipalName,accountEnabled   User.Read.All
 *   sent mail        /v1.0/users/{upn}/mailFolders/sentitems/messages?$select=subject,bodyPreview,... (OFF unless dlp.sent_mail_scan:
 *                    Mail.Read lets the app read every mailbox - an organisation decides that, the platform does not ask for it)
 *   camera policy    /v1.0/deviceManagement/deviceConfigurations and /{id}/assignments   DeviceManagementConfiguration.Read.All
 *                    (OFF unless dlp.intune_camera)
 * Containment runs ONLY after a different person approved it, ONLY when dlp.actions_enabled is true, and ONLY with the SEPARATE
 * action app (secrets.m365_action - the one M365 Email Administration uses) and these calls (ACT):
 *   DELETE /v1.0/drives/{drive}/items/{item}/permissions/{id}   remove an "anyone" link       Files.ReadWrite.All or Sites.ReadWrite.All
 *   PATCH  /v1.0/users/{id} {accountEnabled:false}              block sign-in                  User.EnableDisableAccount.All
 *   POST   /v1.0/users/{id}/revokeSignInSessions                sign out everywhere            User.RevokeSessions.All
 * A next page is followed only on graph.microsoft.com, so the token never goes anywhere else. Nothing here reads an attachment.
 */
const GRAPH = 'https://graph.microsoft.com';
const UPN = '[A-Za-z0-9._%+\'-]{1,64}(?:@|%40)[A-Za-z0-9.-]{1,200}';
const DRV = '[A-Za-z0-9!_-]{8,200}', ITM = '[A-Za-z0-9!_-]{8,200}', GUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const ISO = '\\d{4}-\\d{2}-\\d{2}T\\d{2}(?::|%3A)\\d{2}(?::|%3A)\\d{2}Z';
const SKIP = '(&\\$skiptoken=[A-Za-z0-9%=_.~-]+)?';
const READ_RE = [
  new RegExp(`^/v1\\.0/security/alerts_v2\\?\\$filter=serviceSource%20eq%20'microsoftDataLossPrevention'%20and%20createdDateTime%20ge%20${ISO}&\\$top=100${SKIP}$`),
  /^\/beta\/security\/informationProtection\/sensitivityLabels$/,
  new RegExp(`^/v1\\.0/drives/${DRV}/items/${ITM}/permissions$`),
  new RegExp(`^/v1\\.0/users/${UPN}\\?\\$select=id,userPrincipalName,accountEnabled$`),
  new RegExp(`^/v1\\.0/users/${UPN}/mailFolders/sentitems/messages\\?\\$select=subject,bodyPreview,toRecipients,ccRecipients,bccRecipients,sentDateTime,hasAttachments&\\$filter=sentDateTime%20ge%20${ISO}&\\$top=50$`),
  new RegExp(`^/v1\\.0/deviceManagement/deviceConfigurations${'(\\?\\$skiptoken=[A-Za-z0-9%=_.~-]+)?'}$`),
  new RegExp(`^/v1\\.0/deviceManagement/deviceConfigurations/${GUID}/assignments$`),
];
const READ = (m, p) => m === 'GET' && READ_RE.some((re) => re.test(p));
const ACT = (m, p) => (m === 'DELETE' && new RegExp(`^/v1\\.0/drives/${DRV}/items/${ITM}/permissions/[A-Za-z0-9!_=+/-]{4,200}$`).test(p))
  || (m === 'PATCH' && new RegExp(`^/v1\\.0/users/${GUID}$`).test(p)) || (m === 'POST' && new RegExp(`^/v1\\.0/users/${GUID}/revokeSignInSessions$`).test(p));
const err = (status, msg) => Object.assign(new Error(msg), { status });
const s = (v, m = 200) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, m);
const isoOf = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');

function client(cred, o, allow) {
  const doFetch = o.fetchImpl || ((...a) => fetch(...a)); let token = null;
  async function login() {
    const form = new URLSearchParams({ grant_type: 'client_credentials', client_id: cred.clientId, scope: GRAPH + '/.default' });
    if (cred.certPem && cred.keyPem) { form.set('client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'); form.set('client_assertion', require('../collect/m365').makeAssertion({ tenant: cred.tenant, clientId: cred.clientId, certPem: cred.certPem, keyPem: cred.keyPem, passphrase: cred.passphrase })); }
    else form.set('client_secret', cred.secret);
    const r = await doFetch(String(cred.authority || 'https://login.microsoftonline.com') + '/' + encodeURIComponent(cred.tenant) + '/oauth2/v2.0/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: form.toString(), signal: AbortSignal.timeout(30000) });
    let j = {}; try { j = await r.json(); } catch (e) { j = {}; /* not JSON: the status says it */ }
    if (!r.ok || !j.access_token) throw err(424, 'sign-in to Microsoft failed (HTTP ' + r.status + ' ' + s(j.error, 60) + ')');
    token = j.access_token;
  }
  const shown = (p) => p.split('?')[0].replace(/[0-9a-f-]{36}/g, '{id}').replace(/\/users\/[^/]+/, '/users/{user}').replace(/\/drives\/[^/]+\/items\/[^/]+/, '/drives/{drive}/items/{item}');
  async function call(method, p, b) {
    if (!allow(method, p)) throw err(400, 'Microsoft 365: refusing ' + method + ' ' + shown(p) + ' - not on the DLP module\'s list');
    if (!token) await login();
    const r = await doFetch(GRAPH + p, { method, headers: Object.assign({ Authorization: 'Bearer ' + token, Accept: 'application/json' }, b ? { 'Content-Type': 'application/json' } : {}), body: b ? JSON.stringify(b) : undefined, signal: AbortSignal.timeout(60000) });
    if (r.status === 204) return {};
    let j = {}; try { j = await r.json(); } catch (e) { j = {}; /* an empty answer */ }
    if (r.status === 403) throw err(424, 'Microsoft refused ' + shown(p) + ' (HTTP 403) - grant the application permission and admin consent');
    if (r.status === 404) return { _missing: true };
    if (!r.ok) throw err(502, 'Microsoft Graph answered HTTP ' + r.status + ' for ' + shown(p) + (j.error && j.error.code ? ' (' + s(j.error.code, 60) + ')' : ''));
    return j;
  }
  const next = (j) => { const n = j && j['@odata.nextLink']; if (!n || !String(n).startsWith(GRAPH + '/')) return null; return String(n).slice(GRAPH.length); };
  return { call, next, drop() { token = null; } };
}

/* reads: each returns its data or throws a 4xx / 5xx with the permission to grant */
function createDlpGraph({ cred, fetchImpl } = {}) {
  const c = () => client(cred(), { fetchImpl }, READ);
  async function all(cl, p, max) { const L = []; let u = p; while (u && L.length < max) { const j = await cl.call('GET', u); if (j._missing) break; L.push(...(j.value || [])); u = cl.next(j); } return L; }
  async function purviewAlerts(sinceMs) {
    const cl = c(); try {
      const L = await all(cl, `/v1.0/security/alerts_v2?$filter=serviceSource%20eq%20'microsoftDataLossPrevention'%20and%20createdDateTime%20ge%20${isoOf(sinceMs)}&$top=100`, 500);
      // only what a finding needs: the title, severity, the user / file / mailbox the evidence names - never a detected value
      return L.map((a) => {
        const ev = Array.isArray(a.evidence) ? a.evidence : [];
        const user = ev.map((e) => (e.userAccount && (e.userAccount.userPrincipalName || e.userAccount.accountName)) || '').find(Boolean) || '';
        const file = ev.map((e) => (e.fileDetails && e.fileDetails.fileName) || '').find(Boolean) || '';
        const mail = ev.some((e) => /mailMessage|mailbox/i.test(String(e['@odata.type'] || '')));
        return { id: s(a.id, 80), title: s(a.title, 200), severity: s(a.severity, 20).toLowerCase(), status: s(a.status, 20), created: s(a.createdDateTime, 30), user: s(user, 120).toLowerCase(), file: s(file, 200), mail, policy: s(a.alertPolicyId || a.detectorId, 80) };
      });
    } finally { cl.drop(); }
  }
  async function labels() { const cl = c(); try { const j = await cl.call('GET', '/beta/security/informationProtection/sensitivityLabels'); return (j.value || []).map((l) => ({ id: s(l.id, 40).toLowerCase(), name: s(l.name || l.displayName, 80), sensitivity: Number(l.sensitivity) || 0 })); } finally { cl.drop(); } }
  async function permissions(drive, item) { const cl = c(); try { const j = await cl.call('GET', `/v1.0/drives/${drive}/items/${item}/permissions`); return j._missing ? null : (j.value || []).map((p) => ({ id: s(p.id, 200), scope: s(p.link && p.link.scope, 20), type: s(p.link && p.link.type, 20) })); } finally { cl.drop(); } }
  async function user(upn) { const cl = c(); try { const j = await cl.call('GET', `/v1.0/users/${encodeURIComponent(upn).replace(/%40/g, '@')}?$select=id,userPrincipalName,accountEnabled`); return j._missing ? null : { id: s(j.id, 36), upn: s(j.userPrincipalName, 120), enabled: j.accountEnabled !== false }; } finally { cl.drop(); } }
  async function sentMail(upn, sinceMs) {
    const cl = c(); try {
      const j = await cl.call('GET', `/v1.0/users/${encodeURIComponent(upn).replace(/%40/g, '@')}/mailFolders/sentitems/messages?$select=subject,bodyPreview,toRecipients,ccRecipients,bccRecipients,sentDateTime,hasAttachments&$filter=sentDateTime%20ge%20${isoOf(sinceMs)}&$top=50`);
      if (j._missing) return [];
      const to = (m) => [].concat(m.toRecipients || [], m.ccRecipients || [], m.bccRecipients || []).map((r) => s(r.emailAddress && r.emailAddress.address, 160).toLowerCase()).filter(Boolean);
      return (j.value || []).map((m) => ({ text: s(m.subject, 400) + '\n' + s(m.bodyPreview, 400), to: to(m), at: s(m.sentDateTime, 30), attachments: !!m.hasAttachments }));
    } finally { cl.drop(); }
  }
  async function cameraConfigs() {
    const cl = c(); try {
      const L = await all(cl, '/v1.0/deviceManagement/deviceConfigurations', 1000), out = [];
      for (const x of L.slice(0, 200)) {
        const t = String(x['@odata.type'] || ''), platform = /ios/i.test(t) ? 'iOS' : /androidWorkProfile/i.test(t) ? 'Android work profile' : /android/i.test(t) ? 'Android' : /windows/i.test(t) ? 'Windows' : /macOS/i.test(t) ? 'macOS' : null;
        if (!platform) continue;
        const hasCam = x.cameraBlocked !== undefined || x.workProfileBlockCamera !== undefined;
        if (!hasCam) continue;
        let groups = [];
        if (/^[0-9a-f-]{36}$/i.test(String(x.id))) { try { const a = await cl.call('GET', `/v1.0/deviceManagement/deviceConfigurations/${x.id}/assignments`); groups = (a.value || []).map((g) => s(g.target && (g.target.groupId || (/allDevices|allLicensedUsers/i.test(String(g.target['@odata.type'])) ? 'all' : '')), 40).toLowerCase()).filter(Boolean); } catch (e) { groups = []; if (e.status === 424) throw e; /* one profile's assignments unreadable: listed without groups */ } }
        out.push({ id: s(x.id, 40), name: s(x.displayName, 120), platform, camera_blocked: x.cameraBlocked === true, work_profile_camera_blocked: x.workProfileBlockCamera === true, groups });
      }
      return out;
    } finally { cl.drop(); }
  }
  return { purviewAlerts, labels, permissions, user, sentMail, cameraConfigs };
}

module.exports = { createDlpGraph, client, READ, ACT, GRAPH };
