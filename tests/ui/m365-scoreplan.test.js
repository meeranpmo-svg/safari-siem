// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// "Raise the score safely" on Microsoft 365 Security (m365-security.html + vendor/zyb-m365sec.js) against the REAL SIEM modules
// (engine/collect/m365-security.js + m365-scoreplan.js) behind a stubbed API with a SYNTHETIC Graph snapshot: the weakest controls with
// real titles, points available and user impact; the trend with one sample shows the value and "trend after 3 days" (no single
// full-width bar); three columns (safe now / pilot first / plan with the business) with who each control affects ("not measurable here"
// where nothing is measured); a non-Microsoft actionUrl never becomes a link; the projected curve; "What to do first" opens the control
// in the plan; propose -> the proposer is refused as approver (four-eyes) -> another person approves -> done -> verified by the score;
// third party with its vendor shown apart; the AI advisor's answer escaped (fake model, real guard loop); a hostile control title stays
// text; a viewer sees counts only and no Propose / advisor; the improvement actions not read say which permission to grant.
// Run (brand rule, tests/ui/README.md): node tools/brand/apply-brand.js --all-modules && (cd tests/ui && PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node m365-scoreplan.test.js); node tools/brand/apply-brand.js
const http = require('http'), fs = require('fs'), os = require('os'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
const SIEM = process.env.SENTRA_SIEM || path.resolve(__dirname, '../..', 'backend', 'siem');
const M = require(path.join(SIEM, 'engine/collect/m365-security'));
const SP = require(path.join(SIEM, 'engine/collect/m365-scoreplan'));
const { createState } = require(path.join(SIEM, 'engine/soc/state'));
const { fakeApi } = require(path.join(SIEM, 'tests/soc-fakes'));
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const XSS = '<img src=x onerror="window.__xss=1">';
const D = 86400000, iso = (ms) => new Date(Date.now() - ms).toISOString(), okb = (data) => ({ ok: true, data });
const RAW = [
  { id: 'AdminMFAV2', title: 'Ensure multifactor authentication is enabled for all users in administrative roles', controlCategory: 'Identity', maxScore: 10, userImpact: 'Low', implementationCost: 'Low', remediation: '<p>Create a Conditional Access policy for the admin roles.</p>', actionUrl: 'https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies' },
  { id: 'MFARegistrationV2', title: 'Ensure multifactor authentication is enabled for all users', controlCategory: 'Identity', maxScore: 9, userImpact: 'Moderate', implementationCost: 'Moderate' },
  { id: 'BlockLegacyAuthentication', title: 'Enable Conditional Access policies to block legacy authentication', controlCategory: 'Identity', maxScore: 8, userImpact: 'Moderate', implementationCost: 'Low' },
  { id: 'meeting_restrictanonymousjoin_v1', title: 'Restrict anonymous users from joining meetings', controlCategory: 'Apps', maxScore: 4, userImpact: 'Low', implementationCost: 'Low', actionUrl: 'https://evil.example/phish' },
  { id: 'dlp_datalossprevention', title: 'Turn on DLP policies', controlCategory: 'Data', maxScore: 10, userImpact: 'Low', implementationCost: 'Low', remediation: 'Create a DLP policy in test mode first.', actionUrl: 'https://compliance.microsoft.com/datalossprevention' },
  { id: 'scid_2508', title: 'Turn on tamper protection ' + XSS, controlCategory: 'Device', maxScore: 6, userImpact: 'Low', implementationCost: 'Low', actionUrl: 'https://security.microsoft.com.evil.example/x' },
  { id: 'scid_93', title: 'Block execution of potentially obfuscated scripts', controlCategory: 'Device', maxScore: 9, userImpact: 'High', implementationCost: 'Moderate' },
];
const notReg = Array.from({ length: 369 }, (_, i) => ({ name: 'User ' + i + ' (synthetic)', upn: 'u' + i + '.syn@safari.syn', admin: i < 3 }));
function snap(scores, profilesOk) {
  const S = Object.assign({ AdminMFAV2: 5, MFARegistrationV2: 0, BlockLegacyAuthentication: 2, meeting_restrictanonymousjoin_v1: 0, dlp_datalossprevention: 0, scid_2508: 0, scid_93: 0 }, scores || {});
  const signins = Array.from({ length: 40 }, (_, i) => ({ time: iso(i * 3600000), upn: 'p' + (i % 10) + '.syn@safari.syn', status: i % 10 === 0 ? 'Failed' : 'Success', client: i === 3 ? 'IMAP4' : 'Browser' }));
  const prof = profilesOk === false ? { ok: false, perm: 'SecurityEvents.Read.All', error: 'permission not granted' } : okb(RAW.map(SP.profileOf));
  return { configured: true, updated: iso(0), signinsOk: true, signins,
    blocks: { secureScore: { ok: true }, secureScoreProfiles: profilesOk === false ? { ok: false, perm: 'SecurityEvents.Read.All', error: 'permission not granted' } : { ok: true }, mfa: { ok: true }, riskyUsers: { ok: true }, riskDetections: { ok: true }, conditionalAccess: { ok: true }, defenderAlerts: { ok: true }, signins: { ok: true } },
    security: { secureScore: okb({ current: 40 + (S.dlp_datalossprevention || 0), max: 100, controls: Object.entries(S).map(([name, score]) => ({ name, cat: 'x', score })), lowest: [{ name: 'scid_93', cat: 'Device', score: 0 }] }),
      secureScoreProfiles: prof, mfa: okb({ users: 400, registered: 31, admins: 5, notRegistered: notReg }), riskyUsers: okb([]), riskDetections: okb([]), conditionalAccess: okb([]), defenderAlerts: okb([]) } };
}

(async () => {
  const state = await createState({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'ssp-p-')) });
  let SNAP = snap();
  // the advisor: a fake model through the real guarded loop - it reads one column, then answers (with a hostile string)
  let asks = 0;
  class Fake { constructor() { this.messages = { create: async (p) => { asks++; const last = p.messages[p.messages.length - 1];
    if (typeof last.content === 'string') return { stop_reason: 'tool_use', usage: {}, content: [{ type: 'tool_use', id: 't1', name: 'list_controls', input: { column: 'safe' } }] };
    return { stop_reason: 'tool_use', usage: {}, content: [{ type: 'tool_use', id: 't2', name: 'submit_answer', input: { summary: 'Start with DLP ' + XSS, picks: [{ control: 'dlp_datalossprevention', why: 'Low impact, nobody measured' }, { control: 'made_up', why: 'x' }] } }] }; } }; } }
  const config = { soc_analyst: {}, ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } }; Object.defineProperty(config, 'secrets', { value: { netops: { anthropic_api_key: 'sk-ant-synthetic' } } });
  const api = fakeApi({ realRanks: true });
  M.register(api, { state, config, log: { info() {}, warn() {}, error() {}, every() {} }, noTimers: true, anthropicSdk: Fake, m365Graph: { data: () => SNAP, enabled: () => true, graphGet: async () => [] } });
  let ROLE = 'admin', USER = 'nora.adm';   // an administrator proposes: four-eyes still refuses her approval
  // one sample of yesterday in the Secure Score history: the trend must say "after 3 days", not draw one bar
  state.collection('m365_security_hist').put({ id: '2000-01-01', day: new Date(Date.now() - D + 3 * 3600000).toISOString().slice(0, 10), at: Date.now() - D, score_pct: 39 });
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (c, b2) => { res.writeHead(c, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(b2)); };
    if (u.pathname === '/dashboards/whoami.json') return json(200, { user: USER, role: ROLE });
    if (u.pathname.startsWith('/api/soc/m365/')) {
      let raw = ''; req.on('data', (c) => { raw += c; }); req.on('end', async () => { let b2; try { b2 = raw ? JSON.parse(raw) : undefined; } catch (e) { b2 = undefined; /* not JSON: the route answers 400 */ }
        const r = await api.call(req.method, u.pathname, { role: ROLE, user: USER, body: b2 }); json(r.status, r.body); });
      return;
    }
    if (u.pathname.startsWith('/api/')) return json(404, { error: 'not found' });
    const f = path.join(DASH, u.pathname.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (err, d) => { if (err) { res.writeHead(404); res.end(); return; } res.writeHead(200, { 'Content-Type': u.pathname.endsWith('.js') ? 'application/javascript' : u.pathname.endsWith('.css') ? 'text/css' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/dashboards/m365-security.html?standalone=1';
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch(), errs = [];
  const wait = (p, fn, arg) => p.waitForFunction(fn, arg, { timeout: 15000 }).then(() => true, () => false);
  const T = (p, sel) => p.$eval(sel, (e) => e.textContent.replace(/\s+/g, ' ')).catch(() => '');
  const open = async (q) => { const p = await ctx.newPage(); p.on('pageerror', (x) => errs.push(x.message)); await p.goto(base + (q || '')); await wait(p, () => !document.getElementById('main').hidden && !/Loading…/.test(document.getElementById('plan-b').textContent)); return p; };
  let ctx;
  try {
    ctx = await browser.newContext({ viewport: { width: 1500, height: 1000 } });
    let p = await open();
    // weakest controls: real titles, points available, impact - and the trend with one sample
    const weak = await T(p, '#weak');
    ok(/Turn on DLP policies \+10 pts available of 10 impact Low/.test(weak) && /Ensure multifactor authentication is enabled for all users \+9 pts available/.test(weak), 'weakest controls with titles, points available and impact: ' + weak);
    ok(!(await p.$('#spark')) && /40% today · trend after 3 days \(1 daily sample so far\)/.test(await T(p, '#trend-wait')), 'one sample: the value and "trend after 3 days", no bar: ' + await T(p, '#trend-wait'));
    // three columns
    const col = async (k) => p.$$eval('[data-col="' + k + '"] .ctl', (L) => L.map((e) => e.getAttribute('data-cid')));
    ok(JSON.stringify(await col('safe')) === JSON.stringify(['dlp_datalossprevention', 'scid_2508', 'meeting_restrictanonymousjoin_v1']), 'safe now: ' + await col('safe'));
    ok(JSON.stringify(await col('pilot')) === JSON.stringify(['AdminMFAV2', 'BlockLegacyAuthentication']), 'pilot first: ' + await col('pilot'));
    ok(JSON.stringify((await col('plan')).sort()) === JSON.stringify(['MFARegistrationV2', 'scid_93']), 'plan with the business');
    ok(/Affects: not measurable here: no Teams meeting data/.test(await T(p, '#ctl-meeting_restrictanonymousjoin_v1')), 'not measurable here, no number');
    ok(/Affects: 3 administrators without MFA/.test(await T(p, '#ctl-AdminMFAV2')) && /Affects: 369 members without MFA/.test(await T(p, '#ctl-MFARegistrationV2')), 'measured counts');
    ok(await p.$eval('#ctl-dlp_datalossprevention a', (a) => a.href === 'https://compliance.microsoft.com/datalossprevention' && a.rel.includes('noopener')), 'Open in Microsoft: the allow-listed actionUrl');
    ok(await p.$eval('#ctl-meeting_restrictanonymousjoin_v1 a', (a) => a.href.startsWith('https://security.microsoft.com/securescore')) && await p.evaluate(() => ![].some.call(document.querySelectorAll('a'), (a) => /evil\.example/.test(a.href))), 'a non-Microsoft actionUrl never becomes a link');
    ok(await p.evaluate(() => !window.__xss) && /Turn on tamper protection <img/.test(await T(p, '#ctl-scid_2508')), 'a hostile control title stays text');
    ok(/60 \(60%\) after the safe-now set/.test(await T(p, '#proj')) && /71 \(71%\) after the pilot set/.test(await T(p, '#proj')) && (await p.$$('#plan svg circle')).length === 8, 'projected score and its curve: ' + await T(p, '#proj'));
    // "What to do first" opens the control in the plan
    await p.click('#acts [data-plan="AdminMFAV2"]');
    ok(await wait(p, () => /Ensure multifactor authentication is enabled for all users in administrative roles/.test(document.getElementById('zd').textContent) && /u0\.syn@safari\.syn/.test(document.getElementById('zd').textContent) && /report-only/.test(document.getElementById('zd').textContent)), 'the action opens the control: who, steps (report-only first)');
    await p.evaluate(() => window.zybDetail.close());
    // propose -> four-eyes -> approve by another person -> done -> verified
    await p.click('#ctl-dlp_datalossprevention [data-propose]'); await p.fill('form[data-form="propose"] textarea', 'Low impact and nobody measured as affected'); await p.click('form[data-form="propose"] button[type=submit]');
    ok(await wait(p, () => /SSP-00001 proposed/.test(document.getElementById('ctl-dlp_datalossprevention').textContent)), 'proposed as SSP-00001');
    await p.click('[data-decide="SSP-00001"]'); await p.click('form[data-form="decide"] button[value="approved"]');
    ok(await wait(p, () => [].some.call(document.querySelectorAll('.toast-zyb'), (t) => /four-eyes/.test(t.textContent))), 'the proposer cannot approve, even as administrator (four-eyes)');
    await p.evaluate(() => window.zybDetail.close());
    ROLE = 'admin'; USER = 'syed.syn'; p = await open('&v=2');
    await p.click('[data-decide="SSP-00001"]'); await p.fill('form[data-form="decide"] textarea', 'go ahead'); await p.click('form[data-form="decide"] button[value="approved"]');
    ok(await wait(p, () => /SSP-00001 approved/.test(document.getElementById('ctl-dlp_datalossprevention').textContent)), 'a different person approves');
    await p.click('[data-done="SSP-00001"]'); await p.fill('form[data-form="done"] textarea', 'DLP policy created in test mode, then turned on'); await p.click('form[data-form="done"] button[type=submit]');
    ok(await wait(p, () => /waiting for the points to rise/.test(document.getElementById('plan-b').textContent)), 'done: waiting for the score');
    SNAP = snap({ dlp_datalossprevention: 10 }); p = await open('&v=3');
    ok(/SSP-00001 Turn on DLP policies.*verified.*points 0 → 10/.test(await T(p, '#plan-b')), 'verified by the score: before / after points shown');
    // third party
    await p.click('#ctl-scid_93 [data-ctl]'); await p.selectOption('form[data-form="state"] select', 'third-party'); await p.fill('form[data-form="state"] input[name=vendor]', 'CrowdStrike (synthetic)'); await p.fill('form[data-form="state"] textarea', 'Falcon prevents obfuscated script execution');
    await p.click('form[data-form="state"] button[type=submit]');
    const thirdOk = await wait(p, () => !!document.getElementById('handled') && /Handled by a third party Block execution of potentially obfuscated scripts .*CrowdStrike \(synthetic\)/.test(document.getElementById('handled').textContent.replace(/\s+/g, ' ')) && !document.getElementById('ctl-scid_93'));
    ok(thirdOk, 'third party shown apart, out of the columns');
    // the advisor (escaped, unverified pick marked)
    await p.fill('#adv-q', 'What can we raise safely this week?'); await p.click('#adv-f button[type=submit]');
    ok(await wait(p, () => /Start with DLP <img/.test(document.getElementById('adv-a').textContent)) && await p.evaluate(() => !window.__xss) && /not from the data/.test(await T(p, '#adv-a')) && asks === 2, 'the advisor answers, escaped; an invented control is marked');
    // a viewer: counts only, no Propose, no advisor
    ROLE = 'viewer'; USER = 'vera.syn'; p = await open('&v=4');
    ok(!(await p.$('[data-propose]')) && await p.$eval('#adv', (x) => x.hidden), 'a viewer cannot propose and has no advisor');
    await p.click('#ctl-AdminMFAV2 [data-ctl]'); ok(await wait(p, () => /names are shown to analysts and above/.test(document.getElementById('zd').textContent) && !/u0\.syn/.test(document.getElementById('zd').textContent)), 'a viewer sees counts, not names');
    // the improvement actions not read: which permission to grant
    ROLE = 'analyst'; USER = 'ana.syn'; SNAP = snap(null, false); p = await open('&v=5');
    ok(/grant SecurityEvents\.Read\.All/i.test(await T(p, '#plan-perm')) && /SecurityEvents\.Read\.All/.test(await T(p, '#weak-perm')) && /scid_93/.test(await T(p, '#weak')), 'not read: the permission is named, the raw control is shown as is');
    SNAP = { configured: false, reason: 'first sync pending' }; p = await open('&v=6'); ok(/not connected/.test(await T(p, '#plan-b')), 'not connected says what to do');
    ok(!errs.length, 'no page errors: ' + errs.join(' | '));
  } finally { await browser.close(); srv.close(); }
  console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n);
  process.exit(bad ? 1 : 0);
})().catch((x) => { console.error(x); process.exit(1); });
