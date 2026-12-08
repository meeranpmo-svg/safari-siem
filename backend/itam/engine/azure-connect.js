// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * "Connect Azure" - the guided assistant for Azure Cloud Servers (azure-cloud.html and the Integration Hub's Azure card), the same
 * step / check / plain-fix pattern as the network device onboarding assistant (SIEM netops/net-onboard.js). From the customer: they
 * had trouble with the portal steps, so every step says exactly what to click, the platform CHECKS what it can, and each failure
 * comes with a fix in plain words. Progress is stored per connection (the read credential), resumes where it stopped, and every
 * step is audited.
 *   1 app            the app registration "zyb-azure-read" with the Reader role: the exact portal clicks and, as an alternative, the
 *                    Azure CLI to copy - the PERSON runs them in the portal or their own shell; the platform creates nothing in Azure
 *   2 credentials    tenant ID, client ID (GUIDs) and the client secret: sealed in the Asset Discovery vault (credential kind "azure")
 *                    and chosen as Azure Cloud Servers' read credential - admin only, a person, the secret never returned or logged
 *   3 egress         from the platform server, a TCP + TLS handshake to login.microsoftonline.com:443 and management.azure.com:443 -
 *                    nothing is sent but the TLS hello, no credential; timed out / refused / DNS / TLS inspected each with a fix that
 *                    names the platform server's address and the two hosts and points at FortiGate Administration (a four-eyes plan)
 *   4 signin         the token (client credentials): the AADSTS code is taken from Microsoft's answer and mapped to a plain fix (wrong
 *                    tenant, wrong client ID, wrong or expired secret, app disabled, Conditional Access); the secret is never echoed
 *   5 subscriptions  the subscriptions the app can see (ARM GET /subscriptions) and, for each, whether Reader is effective (a Resource
 *                    Graph read inside that subscription); missing → the exact IAM clicks and the CLI; the credential's own list
 *                    compared with what is visible
 *   6 data           optional: Defender for Cloud, Azure Backup, Update Manager and Advisor each present / not enabled / no permission,
 *                    and what to switch on
 *   7 action         optional: a SEPARATE app with Virtual Machine Contributor for the four-eyes VM power changes - the steps, then
 *                    the same sign-in test; chosen as the action credential only when it signs in
 *   8 first_read     reads Azure now and lists where Azure appears (Azure Cloud Servers, Unified Patch Management, the asset register,
 *                    Capacity Planning, the Servers, Hyper-V & Azure Command Center, Operations Command) with their state and links (brand.pageFor)
 * Every Azure call here is a READ: the token, GET /subscriptions and Resource Graph queries (pinned in tests/azure-connect.test.js).
 */
const net = require('node:net');
const tls = require('node:tls');
const { body } = require('./check');
const { isHuman } = require('./approve-scopes');
const ORG = require('./brand');

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HOSTS = ['login.microsoftonline.com', 'management.azure.com'];
const READ_APP = 'zyb-azure-read', ACT_APP = 'zyb-azure-vm-ops';
const STEPS = [['app', 'Create the app registration (Reader)', true], ['credentials', 'Tenant ID, client ID and secret (sealed)', true], ['egress', 'The platform server reaches Azure (HTTPS 443)', true],
  ['signin', 'Sign-in test', true], ['subscriptions', 'Subscriptions and the Reader role', true], ['data', 'Defender, Backup, Update Manager, Advisor (optional)', false],
  ['action', 'Action app for VM power changes (optional)', false], ['first_read', 'First read and where Azure appears', true]];
const STEP_KEYS = STEPS.map((s) => s[0]);
const CHECKS = ['egress', 'signin', 'subscriptions', 'data', 'action', 'first_read', 'all'];
const RANK = { viewer: 0, analyst: 1, operator: 2, admin: 3 };
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });
const clip = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 300);
const pip = () => (ORG.platform_ip || '').trim();
const pipText = () => (pip() ? 'the platform server (' + pip() + ')' : 'the platform server');

// ---------------------------------------------------------------- the guide (static text: what the PERSON does in Azure)
const IAM_CLICKS = (sub, app) => ['Azure portal → Subscriptions → ' + (sub || '<the subscription>') + ' → Access control (IAM)', '+ Add → Add role assignment',
  'Role: Reader → Next', 'Assign access to: User, group, or service principal → + Select members → search "' + (app || READ_APP) + '" → Select', 'Review + assign (twice)'];
const IAM_CLI = (subId, app) => 'az role assignment create --assignee <client-id of ' + (app || READ_APP) + '> --role Reader --scope /subscriptions/' + (subId || '<subscription-id>');
function guide() {
  return {
    who_runs: 'You (or your Azure administrator) do these steps in the Azure portal or in your own shell. The platform never signs in to Azure as you and never creates anything in Azure.',
    secret_rule: 'The client secret is shown ONCE, when it is created. Paste it only into this platform\'s form (step 2), where it is sealed. Never put it in e-mail, chat, a ticket or a file.',
    app: { name: READ_APP, role: 'Reader',
      needs: 'An account that may register applications (Application Administrator or Global Administrator) and that is Owner or User Access Administrator of the subscriptions (to assign Reader).',
      portal: ['Sign in to portal.azure.com', 'Microsoft Entra ID → App registrations → + New registration', 'Name: ' + READ_APP + ' · Supported account types: "Accounts in this organizational directory only (Single tenant)" · Redirect URI: leave empty → Register',
        'On the app\'s Overview copy "Application (client) ID" and "Directory (tenant) ID" (two GUIDs) - you enter them in step 2',
        'Certificates & secrets → Client secrets → + New client secret → Description "zyb platform", Expires: 12 months (or your policy) → Add',
        'Copy the VALUE column at once (not the "Secret ID" - that is a GUID and will not work). It is shown only once',
        'Give the app the Reader role on each subscription: ' + IAM_CLICKS(null, READ_APP).join(' → '),
        'Nothing else: no API permissions (Microsoft Graph) and never Contributor or Owner - this app only reads'],
      cli_note: 'Alternative to the portal: the Azure CLI, in Azure Cloud Shell or your own shell after "az login". Its output shows appId (the client ID), tenant (the tenant ID) and password (the secret, shown once) - copy them into step 2 only and do not keep the output.',
      cli: ['az login --tenant <tenant-id>', 'az account list --query "[].{name:name, id:id}" -o table', 'az ad sp create-for-rbac --name ' + READ_APP + ' --role Reader --scopes /subscriptions/<subscription-id>',
        '# more subscriptions later: ' + IAM_CLI(null, READ_APP)] },
    action: { name: ACT_APP, role: 'Virtual Machine Contributor',
      why: 'Optional. Only for start / stop / deallocate / restart, and only after a second administrator approves the change. A SEPARATE app so the read app stays read-only.',
      portal: ['Microsoft Entra ID → App registrations → + New registration → Name: ' + ACT_APP + ' (single tenant) → Register; copy its Application (client) ID',
        'Certificates & secrets → + New client secret → Add → copy the VALUE (shown once)',
        'Subscriptions (or only the resource groups whose VMs may be powered) → Access control (IAM) → + Add → Add role assignment → Role: Virtual Machine Contributor → Members: ' + ACT_APP + ' → Review + assign'],
      cli: ['az ad sp create-for-rbac --name ' + ACT_APP + ' --role "Virtual Machine Contributor" --scopes /subscriptions/<subscription-id>/resourceGroups/<resource-group>'] },
    hosts: HOSTS, platform_ip: pip() || null,
  };
}

// ---------------------------------------------------------------- step 3: egress (pure mapping + a TCP / TLS handshake)
// a TLS handshake with the certificate checked against the system CAs: nothing but the hello is sent, no credential.
// code: open | timeout | refused | dns | unreachable | tls | reset | error
function tlsProbe(host, port = 443, timeoutMs = 6000) {
  return new Promise((ok) => {
    let done = false, s = null; const t0 = Date.now();
    const fin = (code, detail) => { if (done) return; done = true; try { if (s) s.destroy(); } catch (e) { /* already closed */ } ok({ code, detail: clip(detail, 120), ms: Date.now() - t0 }); };
    try {
      s = tls.connect({ host, port, servername: host, rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] });
      s.setTimeout(timeoutMs, () => fin('timeout'));
      s.once('secureConnect', () => fin('open'));
      s.once('error', (e) => { const c = String(e.code || '');
        fin(c === 'ECONNREFUSED' ? 'refused' : c === 'ENOTFOUND' || c === 'EAI_AGAIN' ? 'dns' : /EHOSTUNREACH|ENETUNREACH|EHOSTDOWN/.test(c) ? 'unreachable' : c === 'ETIMEDOUT' ? 'timeout'
          : c === 'ECONNRESET' || c === 'EPIPE' ? 'reset' : /CERT|SELF_SIGNED|UNABLE_TO|DEPTH_ZERO|ALTNAME/.test(c) ? 'tls' : 'error', c || e.message); });
    } catch (e) { fin('error', e.message); }
  });
}
const FGT_FIX = () => 'On the FortiGate in front of the platform server this is one firewall policy: source ' + (pip() || 'the platform server') + ', destination two FQDN addresses (login.microsoftonline.com, management.azure.com), service HTTPS, ACCEPT, NAT on. Propose it in FortiGate Administration as a Policy & Objects plan - a second administrator approves it (four-eyes).';
function egressText(host, r) {
  const P = pipText();
  if (r.code === 'open') return { host, state: 'pass', code: 'open', ms: r.ms, detail: 'HTTPS (TLS) to ' + host + ':443 works from ' + P + (r.ms != null ? ' in ' + r.ms + ' ms' : '') + ' - certificate trusted.' };
  const base = { host, state: 'fail', code: r.code, ms: r.ms };
  if (r.code === 'timeout') return Object.assign(base, { detail: 'No answer from ' + host + ':443 - the connection timed out: something drops HTTPS from ' + P + '.',
    fix: 'Allow ' + P + ' to reach ' + HOSTS.join(' and ') + ' on TCP 443 (HTTPS) to the internet. ' + FGT_FIX() });
  if (r.code === 'refused') return Object.assign(base, { detail: host + ':443 refused the connection from ' + P + ' - a firewall or proxy on the path rejects it.',
    fix: 'Allow ' + P + ' to reach ' + HOSTS.join(' and ') + ' on TCP 443 (HTTPS). ' + FGT_FIX() });
  if (r.code === 'dns') return Object.assign(base, { detail: P + ' cannot resolve ' + host + ' (DNS).',
    fix: 'Give the platform server a DNS server that resolves internet names (netplan nameservers / /etc/resolv.conf) and allow DNS (UDP and TCP 53) from ' + (pip() || 'it') + ' to that server; then check again.' });
  if (r.code === 'unreachable') return Object.assign(base, { detail: 'The network reports ' + host + ' unreachable from ' + P + ' (no route).',
    fix: 'The platform server has no route to the internet: check its default gateway, then allow ' + HOSTS.join(' and ') + ' on TCP 443. ' + FGT_FIX() });
  if (r.code === 'tls') return Object.assign(base, { detail: 'The connection to ' + host + ' was answered with a certificate the platform does not trust (' + (r.detail || 'certificate error') + ') - something on the path inspects HTTPS.',
    fix: 'Exempt ' + HOSTS.join(' and ') + ' from SSL deep inspection for ' + (pip() || 'the platform server') + ' (on the FortiGate: the policy\'s SSL/SSH inspection profile set to certificate-inspection, or an exemption for the two hosts) - the platform never switches certificate checks off.' });
  if (r.code === 'reset') return Object.assign(base, { detail: 'The connection to ' + host + ' was reset during the TLS handshake - a web filter or IPS on the path cut it.',
    fix: 'Allow ' + HOSTS.join(' and ') + ' for ' + (pip() || 'the platform server') + ' in the web filter / application control of that policy. ' + FGT_FIX() });
  return Object.assign(base, { detail: 'The connection to ' + host + ':443 failed: ' + (r.detail || 'unknown error') + '.', fix: 'Check the network path from the platform server to the internet, then check again.' });
}

// ---------------------------------------------------------------- step 4: sign-in (AADSTS codes → plain fixes; the secret never echoed)
const AADSTS = {
  90002: ['tenant', 'Microsoft found no tenant with this tenant ID.', 'Copy the Directory (tenant) ID again: Microsoft Entra ID → Overview → Tenant ID (or the app\'s Overview → Directory (tenant) ID), and save it in step 2.'],
  900023: ['tenant', 'The tenant ID is not a valid tenant.', 'Copy the Directory (tenant) ID again: Microsoft Entra ID → Overview → Tenant ID, and save it in step 2.'],
  90072: ['tenant', 'The app is not in this tenant.', 'The client ID belongs to another directory: copy the Directory (tenant) ID from that app\'s Overview, or register the app in this tenant (step 1).'],
  700016: ['client', 'No application with this client ID exists in the tenant.', 'Copy the Application (client) ID from App registrations → ' + READ_APP + ' → Overview (not the Object ID, not the tenant ID) and save it in step 2. If the app was deleted, create it again (step 1).'],
  7000215: ['secret', 'The client secret is wrong.', 'Most often the "Secret ID" was copied instead of the secret\'s VALUE. App registrations → the app → Certificates & secrets → + New client secret → copy the VALUE at once → save it in step 2 (the old one can be deleted).'],
  7000222: ['secret-expired', 'The client secret has expired.', 'App registrations → the app → Certificates & secrets → + New client secret → copy the VALUE → save it in step 2; then delete the expired secret. Note the new expiry date.'],
  7000112: ['disabled', 'The application is disabled in the tenant.', 'Microsoft Entra ID → Enterprise applications → the app → Properties → "Enabled for users to sign-in?" = Yes → Save.'],
  7000114: ['disabled', 'The application is not allowed to sign in.', 'Microsoft Entra ID → Enterprise applications → the app → Properties → "Enabled for users to sign-in?" = Yes → Save.'],
  53003: ['conditional-access', 'Conditional Access blocked the sign-in.', 'A Conditional Access policy for workload identities blocks this app (often by location): exclude the app, or add the platform\'s public internet address as a named location, in Microsoft Entra ID → Protection → Conditional Access.'],
};
function aadCode(r) {
  const j = (r && r.json) || {};
  if (Array.isArray(j.error_codes) && j.error_codes.length && Number.isInteger(+j.error_codes[0])) return String(+j.error_codes[0]);
  const m = /AADSTS(\d{5,7})/.exec(String(j.error_description || '') + ' ' + String((r && r.text) || '')); return m ? m[1] : null;
}
// Microsoft's own first sentence, for the record - never anything that carries the secret
function aadSaid(r, secret) {
  let s = String(((r && r.json) || {}).error_description || '').split(/\r?\n|Trace ID|Correlation ID/)[0];
  if (secret) s = s.split(secret).join('[secret]');
  return clip(s.replace(/(client[_ ]?secret|password|secret)\s*[:=]\s*\S+/gi, '$1 [removed]'), 220);
}
function signinText(r, ms, secret) {
  if (r.status === 200 && r.json && r.json.access_token) return { state: 'pass', code: null, ms, detail: 'Signed in to Microsoft Entra ID with the app (client credentials) in ' + ms + ' ms.' };
  const code = aadCode(r), M = code && AADSTS[code];
  if (M) return { state: 'fail', code: 'AADSTS' + code, kind: M[0], ms, detail: M[1] + ' (AADSTS' + code + ')', fix: M[2], microsoft: aadSaid(r, secret) };
  return { state: 'fail', code: code ? 'AADSTS' + code : 'HTTP ' + r.status, kind: 'other', ms, detail: 'Microsoft refused the sign-in' + (code ? ' (AADSTS' + code + ')' : ' (HTTP ' + r.status + ')') + '.',
    fix: 'Check the tenant ID, the client ID and the secret\'s VALUE (step 2). If they are right, search the code on learn.microsoft.com ("AADSTS error codes").', microsoft: aadSaid(r, secret) };
}

// ---------------------------------------------------------------- steps 5 / 6: the Resource Graph checks (GET / read queries only)
const DATA = [
  ['defender', 'Defender for Cloud', "SecurityResources | where type =~ 'microsoft.security/securescores' | project id | limit 1",
    'Microsoft Defender for Cloud → Environment settings → each subscription → switch on at least Foundational CSPM (the secure score); Defender for Servers adds the findings per VM.', 'Give ' + READ_APP + ' the Security Reader role on the subscription (Access control (IAM) → Add role assignment → Security Reader).'],
  ['backup', 'Azure Backup', "RecoveryServicesResources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | project id | limit 1",
    'No VM is protected yet: Recovery Services vault → + Backup → Azure → Azure Virtual Machine → a backup policy → Add the VMs → Enable backup. The Maintain → Backup list shows which VMs.', 'Give ' + READ_APP + ' Reader on the subscription or resource group that holds the Recovery Services vault.'],
  ['updates', 'Update Manager', "PatchAssessmentResources | where type =~ 'microsoft.compute/virtualmachines/patchassessmentresults' | project id | limit 1",
    'Azure Update Manager → Machines → select the VMs → Update settings → Periodic assessment: Enable → Save (or assign the built-in policy "Configure periodic checking for missing system updates on azure virtual machines").', 'Give ' + READ_APP + ' Reader on the subscriptions of the VMs.'],
  ['advisor', 'Azure Advisor', "AdvisorResources | where type =~ 'microsoft.advisor/recommendations' | project id | limit 1",
    'Advisor runs by itself: no recommendation now means nothing to right-size or shut down - nothing to enable.', 'Give ' + READ_APP + ' Reader on the subscriptions.'],
];
const SUB_Q = "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId | limit 1";

function createAzureConnect(app, o) {
  const now = o.now || Date.now, iso = () => new Date(now()).toISOString(), request = o.request, LOGIN = o.login, ARM = o.arm;
  const probe = o.egressProbe || tlsProbe, X = o.cloud;
  const col = () => app.store.collection('azure_connect');
  const vault = () => (app.discovery && app.discovery.vault) || null;
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action: 'azure.connect.' + action, target, detail }); };
  const warn = (k, msg, d) => { if (app.log && app.log.every) app.log.every('azure.connect.' + k, 600000, 'warn', msg, d || {}); };
  const person = (who, what) => { if (!isHuman(who && who.user)) throw bad('a person ' + what + ' - not a service or AI identity', 403); };

  const keyOf = () => { const S = X.settings(); return S.credential_id ? 'conn:' + S.credential_id : 'draft'; };
  const prog = (k) => col().get(k || keyOf()) || { id: k || keyOf(), steps: {} };
  function save(step, r, who, k) {
    const p = prog(k), cur = Object.assign({ at: iso(), by: who ? who.user : '' }, r);
    p.steps = Object.assign({}, p.steps, { [step]: cur }); p.updated = iso(); col().put(p); return cur;
  }
  function openCred(id) {
    const V = vault(); if (!V || !V.available()) throw bad('the credential vault is not available on this server', 409);
    if (!id) throw bad('no Azure credential yet - do step 2 first', 409);
    const c = V.open(id); if (c.kind !== 'azure') { c.release(); throw bad('credential ' + id + ' is not an Azure credential'); }
    return c;
  }
  const hdr = (bearer) => ({ Authorization: 'Bearer ' + bearer, 'Content-Type': 'application/json', Accept: 'application/json' });
  async function tokenOf(c) {
    const form = new URLSearchParams({ grant_type: 'client_credentials', client_id: c.target.client_id, client_secret: c.secret.client_secret, scope: 'https://management.azure.com/.default' }).toString();
    const t0 = now(); let r;
    try { r = await request(LOGIN + '/' + encodeURIComponent(c.target.tenant_id) + '/oauth2/v2.0/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: form, timeout: 20000, timeoutMs: 20000 }); }
    catch (e) { return { res: { state: 'fail', code: String(e.code || 'network'), kind: 'network', ms: now() - t0, detail: 'Microsoft Entra ID could not be reached from ' + pipText() + ' (' + clip(e.code || e.message, 60) + ').', fix: 'Run step 3 (egress): it names what blocks login.microsoftonline.com.' } }; }
    const res = signinText(r, now() - t0, c.secret.client_secret);
    return { res, bearer: res.state === 'pass' ? r.json.access_token : null };
  }
  async function graph(bearer, q, subs) {
    const b = { query: q, options: { $top: 5 } }; if (subs && subs.length) b.subscriptions = subs;
    const r = await request(ARM + '/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01', { method: 'POST', headers: hdr(bearer), body: JSON.stringify(b), timeout: 30000, timeoutMs: 30000 });
    const rows = r.json && Array.isArray(r.json.data) ? r.json.data : r.json && r.json.data && Array.isArray(r.json.data.rows) ? r.json.data.rows : [];
    return { status: r.status, rows };
  }

  // ---- the checks
  async function egress(who) {
    const hosts = [];
    for (const h of HOSTS) { let r; try { r = await probe(h, 443); } catch (e) { r = { code: 'error', detail: e.message }; } hosts.push(egressText(h, r)); }
    const okAll = hosts.every((h) => h.state === 'pass');
    const res = { state: okAll ? 'pass' : 'fail', hosts, detail: okAll ? 'HTTPS to ' + HOSTS.join(' and ') + ' works from ' + pipText() + '.' : hosts.filter((h) => h.state !== 'pass').map((h) => h.detail).join(' '),
      fix: okAll ? null : hosts.find((h) => h.fix).fix, link: okAll ? null : { page: ORG.pageFor('fortigate-admin.html'), label: 'FortiGate Administration' } };
    save('egress', res, who); audit(who, 'egress', 'azure', { state: res.state, hosts: hosts.map((h) => h.host + ':' + h.code) });
    return res;
  }
  async function signin(who, credId, step) {
    const c = openCred(credId); let out;
    try { out = await tokenOf(c); } finally { c.release(); }
    save(step || 'signin', out.res, who); audit(who, step || 'signin', credId, { state: out.res.state, code: out.res.code || null });
    return out.res;
  }
  async function subscriptions(who) {
    const S = X.settings(), c = openCred(S.credential_id), wanted = ((c.target && c.target.subscriptions) || []).map((x) => String(x).toLowerCase());
    let res;
    try {
      const t = await tokenOf(c);
      if (!t.bearer) res = { state: 'fail', detail: 'The sign-in failed, so the subscriptions cannot be listed.', fix: 'Fix step 4 (sign-in) first.', subs: [] };
      else {
        const r = await request(ARM + '/subscriptions?api-version=2022-12-01', { method: 'GET', headers: hdr(t.bearer), timeout: 30000, timeoutMs: 30000 });
        if (r.status >= 300 || !r.json) res = { state: 'fail', detail: 'Azure Resource Manager answered HTTP ' + r.status + ' to the subscription list.', fix: 'Check again in a minute; if it repeats, check the egress to management.azure.com (step 3).', subs: [] };
        else {
          const vis = (Array.isArray(r.json.value) ? r.json.value : []).slice(0, 50).map((s) => ({ id: String(s.subscriptionId || '').toLowerCase(), name: clip(s.displayName, 120), state: clip(s.state, 20) })).filter((s) => GUID.test(s.id));
          const subs = [];
          for (const s of vis) {
            let reader = 'no', why = '';
            try { const g = await graph(t.bearer, SUB_Q, [s.id]); reader = g.status === 200 && g.rows.length ? 'yes' : 'no'; if (g.status !== 200) why = 'Resource Graph HTTP ' + g.status; }
            catch (e) { reader = 'unknown'; why = clip(e.code || e.message, 80); }
            subs.push({ id: s.id, name: s.name, state: s.state, visible: true, in_list: !wanted.length || wanted.includes(s.id), reader, why, fix: reader === 'yes' ? null : { portal: IAM_CLICKS(s.name, READ_APP), cli: IAM_CLI(s.id, READ_APP) } });
          }
          for (const w of wanted) if (!subs.some((s) => s.id === w)) subs.push({ id: w, name: null, state: null, visible: false, in_list: true, reader: 'no', why: 'the app has no role on it', fix: { portal: IAM_CLICKS(w, READ_APP), cli: IAM_CLI(w, READ_APP) } });
          const read = subs.filter((s) => s.in_list && s.reader === 'yes'), missing = subs.filter((s) => s.in_list && s.reader !== 'yes'), extra = subs.filter((s) => !s.in_list);
          const state = !read.length ? 'fail' : missing.length ? 'warn' : 'pass';
          res = { state, subs, read: read.length, missing: missing.length, not_in_list: extra.length,
            detail: !vis.length ? 'The app signs in but sees no subscription: it has no role on any subscription yet.'
              : read.length + ' subscription(s) readable with Reader' + (missing.length ? ', ' + missing.length + ' without Reader' : '') + (extra.length ? ', ' + extra.length + ' visible but not in the credential\'s subscription list (not read)' : '') + '.',
            fix: state === 'pass' ? null : 'Give ' + READ_APP + ' the Reader role on ' + (missing.length ? 'each subscription marked "no Reader"' : 'the subscriptions to read') + ': ' + IAM_CLICKS(null, READ_APP).join(' → ') + '. Role assignments take up to 10 minutes to apply - then check again.',
            cli: state === 'pass' ? null : IAM_CLI(null, READ_APP), list: wanted.length ? 'set' : 'all visible' };
        }
      }
    } finally { c.release(); }
    save('subscriptions', res, who); audit(who, 'subscriptions', S.credential_id, { state: res.state, read: res.read || 0, missing: res.missing || 0, not_in_list: res.not_in_list || 0 });
    return res;
  }
  async function data(who) {
    const S = X.settings(), c = openCred(S.credential_id), subs = (c.target && c.target.subscriptions) || []; let res;
    try {
      const t = await tokenOf(c);
      if (!t.bearer) res = { state: 'fail', detail: 'The sign-in failed.', fix: 'Fix step 4 (sign-in) first.', items: [] };
      else {
        const items = [];
        for (const [key, label, q, enable, perm] of DATA) {
          let st, why = '';
          try { const g = await graph(t.bearer, q, subs); st = g.status === 200 ? (g.rows.length ? 'present' : 'not enabled') : g.status === 401 || g.status === 403 ? 'no permission' : 'error'; if (st === 'error') why = 'HTTP ' + g.status; }
          catch (e) { st = 'error'; why = clip(e.code || e.message, 80); }
          if (key === 'advisor' && st === 'not enabled') st = 'nothing to do';
          items.push({ key, label, state: st, why, fix: st === 'not enabled' ? enable : st === 'no permission' ? perm : st === 'nothing to do' ? enable : st === 'error' ? 'Check again later.' : null });
        }
        const gaps = items.filter((i) => !['present', 'nothing to do'].includes(i.state));
        res = { state: gaps.length ? 'warn' : 'pass', items, detail: gaps.length ? gaps.map((i) => i.label + ': ' + i.state).join(' · ') : 'Defender, Backup, Update Manager and Advisor all return data.' };
      }
    } finally { c.release(); }
    save('data', res, who); audit(who, 'data', S.credential_id, { state: res.state, items: (res.items || []).map((i) => i.key + ':' + i.state) });
    return res;
  }
  async function firstRead(who) {
    await X.refresh(who);
    const res = Object.assign({ state: 'pass' }, checklist());
    res.detail = 'Read ' + res.vms + ' Azure VM(s). Azure now appears in ' + res.places.filter((p) => p.state === 'ok').length + ' place(s).';
    save('first_read', res, who); audit(who, 'first_read', 'azure', { vms: res.vms });
    return res;
  }
  // where Azure appears now, with each place's state and its link (through the brand helper)
  function checklist() {
    const v = X.view('viewer'), T = v.totals || {}, A = app.addons || {}, vms = (v.vms || []).length, p = (h) => ORG.pageFor(h);
    let patch = null; try { const ph = A.patchHub; if (ph && typeof ph.model === 'function') { const m = ph.model(); patch = (m.items || []).filter((i) => (i.signals || []).some((s) => s.source === 'Azure Update Manager')).length; } }
    catch (e) { patch = null; warn('patch', 'azure connect: Unified Patch Management could not be read for the checklist', { err: clip(e.message, 120) }); }
    const places = [
      { key: 'azure', label: 'Azure Cloud Servers', page: p('azure-cloud.html'), state: vms ? 'ok' : 'empty', detail: vms + ' VM(s) · ' + (T.subscriptions || 0) + ' subscription(s)' },
      { key: 'patch', label: 'Unified Patch Management', page: p('patch-management.html'), state: patch ? 'ok' : patch === null ? 'unknown' : 'not yet', detail: patch == null ? 'not installed here' : patch ? patch + ' Azure VM(s) measured from Update Manager' : 'Azure VMs appear once they are in the asset register (below) and Update Manager assesses them' },
      { key: 'register', label: 'Asset register', page: p('inventory.html'), state: vms && !T.not_in_register ? 'ok' : vms ? 'partly' : 'empty', detail: vms ? (vms - (T.not_in_register || 0)) + ' of ' + vms + ' VM(s) in the register' + (T.not_in_register ? ' - add the rest on Azure Cloud Servers → Maintain → Register missing VMs' : '') : 'no VM read yet' },
      { key: 'capacity', label: 'Capacity Planning', page: p('capacity.html'), state: A.capacityPlan || vms ? 'ok' : 'unknown', detail: 'Azure right-sizing and stopped-but-billed VMs' },
      { key: 'infra', label: 'Servers, Hyper-V & Azure Command Center', page: p('infra-command.html'), state: A.infraUnified ? 'ok' : 'unknown', detail: 'Azure VMs beside the physical servers and Hyper-V' },
      { key: 'ops', label: 'Operations Command', page: p('ops-command.html'), state: vms ? 'ok' : 'empty', detail: 'the Azure VMs tile and panel: power, risk, backup, patches, Defender, ports, cost, approvals waiting (counts only)' },
    ];
    return { vms, places };
  }

  // ---- the routes' work
  async function check(b0, who) {
    person(who, 'runs the Azure checks');
    const b = body(b0 || {}).oneOf('step', CHECKS, { required: true }).done();
    const S = X.settings();
    if (b.step === 'egress') return { step: 'egress', result: await egress(who), view: view(who) };
    if (!S.credential_id) throw bad('step: save the tenant ID, client ID and secret first (step 2)', 409);
    if (b.step === 'signin') return { step: 'signin', result: await signin(who, S.credential_id), view: view(who) };
    if (b.step === 'subscriptions') return { step: 'subscriptions', result: await subscriptions(who), view: view(who) };
    if (b.step === 'data') return { step: 'data', result: await data(who), view: view(who) };
    if (b.step === 'action') { if (!S.action_credential_id && !prog().action_credential_id) throw bad('step: no action app saved yet (step 7)', 409); return { step: 'action', result: await signin(who, S.action_credential_id || prog().action_credential_id, 'action'), view: view(who) }; }
    if (b.step === 'first_read') return { step: 'first_read', result: await firstRead(who), view: view(who) };
    // "all": the Maintain → Connection re-check - every read-only check again, one after another
    const out = {}; out.egress = await egress(who);
    out.signin = await signin(who, S.credential_id);
    if (out.signin.state === 'pass') { out.subscriptions = await subscriptions(who); out.data = await data(who); }
    if (S.action_credential_id) out.action = await signin(who, S.action_credential_id, 'action');
    return { step: 'all', result: out, view: view(who) };
  }

  const GUIDF = (k, what) => ({ required: true, max: 40, re: GUID, msg: k + ': the ' + what + ' - a GUID like xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (copy it from the app\'s Overview in the Azure portal)' });
  function secretCheck(s, k) {
    if (s == null) return;
    if (GUID.test(s)) throw bad(k + ': this is the secret\'s ID (a GUID), not its value - copy the VALUE column under Certificates & secrets (create a new secret if it is no longer shown)');
    if (/\s/.test(s)) throw bad(k + ': the secret contains a space or line break - copy the VALUE column only');
  }
  // step 2: the sealed credential (Asset Discovery vault, kind "azure"), chosen as the read credential
  function saveCredentials(b0, who) {
    person(who, 'saves the Azure connection');
    const b = body(b0 || {}).str('tenant_id', GUIDF('tenant_id', 'Directory (tenant) ID')).str('client_id', GUIDF('client_id', 'Application (client) ID'))
      .str('client_secret', { max: 512, min: 8, msg: 'client_secret: the secret\'s VALUE' }).list('subscriptions', { max: 50, item: 'str', itemMax: 40, unique: true }).str('label', { max: 80 }).done();
    secretCheck(b.client_secret, 'client_secret');
    const tenant = b.tenant_id.toLowerCase(), client = b.client_id.toLowerCase();
    if (tenant === client) throw bad('client_id: this is the tenant ID again - copy the Application (client) ID from the app\'s Overview');
    const subs = (b.subscriptions || []).map((s, i) => { if (!GUID.test(s)) throw bad('subscriptions[' + i + ']: a subscription ID (GUID) - Subscriptions in the Azure portal lists them'); return s.toLowerCase(); });
    const V = vault(); if (!V || !V.available()) throw bad('the credential vault is not available on this server', 409);
    const S = X.settings(), cur = S.credential_id ? V.get(S.credential_id) : null; let cred, created = false;
    const target = { tenant_id: tenant, client_id: client, subscriptions: subs };
    if (cur && cur.kind === 'azure') {
      const moved = cur.target.tenant_id !== tenant || cur.target.client_id !== client;
      if (moved && !b.client_secret) throw bad('client_secret: required when the tenant ID or client ID changes - the stored secret is never sent to another app');
      cred = app.discovery.updateCredential(cur.id, Object.assign({ target }, b.label ? { label: b.label } : {}, b.client_secret ? { secret: { client_secret: b.client_secret } } : {}), who);
    } else {
      if (!b.client_secret) throw bad('client_secret is required - the secret\'s VALUE from Certificates & secrets');
      const v = app.discovery.createCredential({ kind: 'azure', label: b.label || 'Azure reader (' + READ_APP + ')', target, secret: { client_secret: b.client_secret } }, who); cred = v.credential || v; created = true;
    }
    const draft = col().get('draft');
    X.setCredential('read', cred.id, who);
    const k = 'conn:' + cred.id, p = prog(k);
    if (draft) { p.steps = Object.assign({}, draft.steps || {}, p.steps); col().remove('draft'); }
    // a new secret or app: the sign-in and what follows are checked again
    for (const s of ['signin', 'subscriptions', 'data', 'first_read']) if (p.steps[s]) p.steps[s] = Object.assign({}, p.steps[s], { state: 'not checked', stale: true });
    p.steps.credentials = { state: 'pass', at: iso(), by: who.user, detail: 'Saved sealed in the vault (' + cred.id + ') · tenant ' + tenant + ' · client ' + client + ' · ' + (subs.length ? subs.length + ' subscription(s) listed' : 'every subscription the app can see') };
    p.updated = iso(); col().put(p);
    audit(who, 'credentials', cred.id, { created, tenant_id: tenant, client_id: client, subscriptions: subs.length, secret_changed: !!b.client_secret });
    return view(who);
  }
  // step 7: the separate action app (Virtual Machine Contributor) - saved sealed, chosen only when it signs in
  async function saveAction(b0, who) {
    person(who, 'saves the Azure action app');
    const b = body(b0 || {}).str('client_id', GUIDF('client_id', 'Application (client) ID of ' + ACT_APP)).str('client_secret', { required: true, max: 512, min: 8, msg: 'client_secret: the secret\'s VALUE' })
      .str('tenant_id', { max: 40, re: GUID, msg: 'tenant_id: the Directory (tenant) ID (a GUID) - leave it empty for the same tenant as the read app' }).done();
    secretCheck(b.client_secret, 'client_secret');
    const S = X.settings(), V = vault(); if (!S.credential_id) throw bad('client_id: connect the read app first (steps 1 - 4)', 409);
    if (!V || !V.available()) throw bad('the credential vault is not available on this server', 409);
    const read = V.get(S.credential_id), client = b.client_id.toLowerCase(), tenant = (b.tenant_id || read.target.tenant_id).toLowerCase();
    if (client === read.target.client_id) throw bad('client_id: use a separate app for actions (' + ACT_APP + ') - the read app stays Reader-only');
    const p0 = prog(), cur = (S.action_credential_id && V.get(S.action_credential_id)) || (p0.action_credential_id && V.get(p0.action_credential_id)) || null; let cred;
    const target = { tenant_id: tenant, client_id: client };
    if (cur && cur.kind === 'azure') cred = app.discovery.updateCredential(cur.id, { target, secret: { client_secret: b.client_secret } }, who);
    else { const v = app.discovery.createCredential({ kind: 'azure', label: 'Azure VM operator (' + ACT_APP + ')', target, secret: { client_secret: b.client_secret } }, who); cred = v.credential || v; }
    const p = prog(); p.action_credential_id = cred.id; col().put(p);
    audit(who, 'action.save', cred.id, { tenant_id: tenant, client_id: client });
    const res = await signin(who, cred.id, 'action');
    if (res.state === 'pass') X.setCredential('action', cred.id, who);
    return Object.assign({ result: res }, { view: view(who) });
  }
  // a step only a person can confirm: the app registration made (1) or the optional action app skipped (7)
  function setStep(b0, who) {
    person(who, 'confirms an Azure step');
    const b = body(b0 || {}).oneOf('step', ['app', 'action', 'data'], { required: true }).oneOf('state', ['done', 'skipped', 'reset'], { required: true }).done();
    if (b.step === 'app' && b.state === 'skipped') throw bad('state: the app registration cannot be skipped - it is how the platform reads Azure');
    if (b.state === 'done' && b.step !== 'app') throw bad('state: step ' + b.step + ' is checked by the platform - run its check');
    save(b.step, b.state === 'reset' ? { state: 'not checked', detail: '' } : { state: b.state === 'done' ? 'pass' : 'skipped', detail: b.state === 'done' ? 'confirmed by ' + who.user + ': the app registration exists with Reader' : 'skipped by ' + who.user }, who);
    audit(who, 'step', b.step, { state: b.state });
    return view(who);
  }

  function view(who) {
    const role = (who && who.role) || 'viewer', op = (RANK[role] || 0) >= RANK.operator, p = prog(), S = X.settings();
    const steps = STEPS.map(([key, label, required]) => {
      const s = p.steps[key] || {};
      let state = s.state || 'not checked';
      if (key === 'credentials' && !S.credential_id) state = 'not checked';
      if (key === 'action' && !s.state && S.action_credential_id) state = 'pass';
      const out = { key, label, required, state, at: s.at || null };
      if (op) Object.assign(out, { detail: s.detail || '', fix: s.fix || null, link: s.link || null, hosts: s.hosts, subs: s.subs, items: s.items, places: s.places, code: s.code || null, kind: s.kind || null, microsoft: s.microsoft || null, by: s.by || null, stale: !!s.stale, cli: s.cli || null });
      return out;
    });
    const cur = steps.find((s) => s.required && s.state !== 'pass') || null;
    const out = { steps, current: cur ? cur.key : null, connected: !!S.credential_id, actions_app: !!S.action_credential_id, done: !cur };
    if (op) { const V = vault(), c = S.credential_id && V && V.available() ? V.get(S.credential_id) : null;
      out.connection = c ? { credential_id: c.id, label: c.label, tenant_id: c.target.tenant_id, client_id: c.target.client_id, subscriptions: (c.target.subscriptions || []).slice(), last_tested: c.last_tested || null } : null;
      out.guide = guide(); }
    return out;
  }
  // the subscriptions strip: Reader per subscription from the last check (or from what was read, when not checked)
  function readerBySub() { const s = prog().steps.subscriptions; const m = {}; for (const x of (s && s.subs) || []) m[x.id] = { reader: x.reader, name: x.name, in_list: x.in_list, at: s.at }; return m; }

  // the last egress check, for the network views: per host its result code and when (no credential is involved)
  function egressState() { const e = prog().steps.egress; return e && e.hosts ? { state: e.state, at: e.at, hosts: e.hosts.map((h) => ({ host: h.host, state: h.state, code: h.code })) } : null; }
  return { view, check, egress: egressState, saveCredentials, saveAction, setStep, readerBySub, checklist, guide, egressText, signinText, aadCode, STEPS: STEP_KEYS };
}

module.exports = { createAzureConnect, tlsProbe, egressText, signinText, aadCode, guide, AADSTS, HOSTS, STEPS, GUID, DATA, IAM_CLI };
