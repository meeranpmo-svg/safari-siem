// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Email Configuration Assistant (engine/collect/mail-config.js) over SYNTHETIC DNS answers, a synthetic Exchange Online read-out and
// synthetic Mimecast events: every DNS check (MX through Mimecast, SPF one record / includes / +all / ~all, DMARC none / no reports,
// DKIM for Microsoft 365 and Mimecast), every Exchange check from the read-out (forwarding, SMTP AUTH, modern auth, auditing, DKIM,
// the Mimecast connectors and lock-down, anti-phishing, external tag), the Mimecast evidence; the read-out is read-only (Get-* only)
// and only its known fields are kept; confirmations only for checks no API reads, older than 180 days expire; risk acceptance limits;
// the routes (analyst / operator / admin and the refused cases, validation, audit); the AI assistant has no tool that changes anything.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { createState } = require('../engine/soc/state');
const MC = require('../engine/collect/mail-config');
const { fakeApi } = require('./soc-fakes');

const NOW = Date.parse('2026-11-28T09:00:00Z');
const nf = () => Object.assign(new Error('nf'), { code: 'ENOTFOUND' });
function resolver(zone) { return {
  resolveMx: async (n) => { if (zone.mx[n]) return zone.mx[n]; throw nf(); },
  resolveTxt: async (n) => { if (zone.txt[n]) return zone.txt[n].map((x) => [x]); throw nf(); },
  resolveCname: async (n) => { if (zone.cname[n]) return [zone.cname[n]]; throw nf(); } }; }
const GOOD = { mx: { 'safari.syn': [{ priority: 10, exchange: 'eu-smtp-inbound-1.mimecast.com' }, { priority: 20, exchange: 'eu-smtp-inbound-2.mimecast.com' }],
    'proj.syn': [{ priority: 0, exchange: 'proj-syn.mail.protection.outlook.com' }] },
  txt: { 'safari.syn': ['v=spf1 include:spf.protection.outlook.com include:eu._netblocks.mimecast.com -all', 'MS=ms123'], '_dmarc.safari.syn': ['v=DMARC1; p=reject; rua=mailto:dmarc@safari.syn'],
    'proj.syn': ['v=spf1 include:spf.protection.outlook.com +all', 'v=spf1 a -all'], '_dmarc.proj.syn': ['v=DMARC1; p=none'], 'mc1._domainkey.safari.syn': ['v=DKIM1; k=rsa; p=MIIB'],
    '_mta-sts.safari.syn': ['v=STSv1; id=1'], '_smtp._tls.safari.syn': ['v=TLSRPTv1; rua=mailto:tls@safari.syn'] },
  cname: { 'selector1._domainkey.safari.syn': 'selector1-safari-syn._domainkey.safari.onmicrosoft.com', 'selector2._domainkey.safari.syn': 'selector2-safari-syn._domainkey.safari.onmicrosoft.com' } };
const READOUT = { generated_by: 'sentra-mail-config', version: 1, at: '2026-11-27T08:00:00Z', org: { AuditDisabled: false, OAuth2ClientProfileEnabled: true }, transport: { SmtpClientAuthenticationDisabled: false },
  outboundSpam: [{ Name: 'Default', IsDefault: true, AutoForwardingMode: 'On' }], remoteDomains: [{ DomainName: '*', AutoForwardEnabled: true }], dkim: [{ Domain: 'safari.syn', Enabled: true }, { Domain: 'proj.syn', Enabled: false }],
  inboundConnectors: [{ Name: 'From Mimecast', Enabled: true, ConnectorType: 'Partner', SenderIPAddresses: ['207.82.80.0/24'], SenderDomains: ['smtp:*;1'], RestrictDomainsToIPAddresses: false, RequireTls: true, EFSkipIPs: [] }],
  outboundConnectors: [{ Name: 'To Mimecast', Enabled: true, SmartHosts: ['eu-smtp-o365-outbound-1.mimecast.com'], UseMXRecord: false, TlsSettings: 'EncryptionOnly', RecipientDomains: ['*'] }],
  antiPhish: [{ Name: 'Office365 AntiPhish Default', Enabled: true, EnableSpoofIntelligence: true, EnableMailboxIntelligenceProtection: false }], externalInOutlook: [{ Enabled: true }], adminAudit: { UnifiedAuditLogIngestionEnabled: true },
  password: 'should-not-be-kept', extra: { secret: 'x' } };
const byId = (v) => Object.fromEntries(v.checks.map((c) => [c.id, c]));

test('DNS checks: MX through Mimecast, SPF, DMARC, DKIM (Microsoft 365 and Mimecast), MTA-STS', async () => {
  const dns = await MC.readDns(['safari.syn', 'proj.syn'], { resolver: resolver(GOOD), selectors: ['mc1'] });
  const C = byId(MC.assess({ settings: { domains: ['safari.syn', 'proj.syn'], gateway: 'mimecast', mimecast_dkim_selectors: ['mc1'] }, dns, now: NOW }));
  assert.equal(C['DNS-MX'].status, 'fail'); assert.ok(C['DNS-MX'].evidence.some((e) => /proj\.syn: MX does not go through Mimecast/.test(e)) && C['DNS-MX'].evidence.some((e) => /safari\.syn: eu-smtp/.test(e)));
  assert.equal(C['DNS-SPF'].status, 'fail'); assert.ok(C['DNS-SPF'].evidence.some((e) => /2 SPF records/.test(e)));
  assert.equal(C['DNS-DMARC'].status, 'fail'); assert.ok(C['DNS-DMARC'].evidence.some((e) => /proj\.syn: p=none/.test(e)));
  assert.equal(C['DNS-DKIM365'].status, 'fail', 'proj.syn has none'); assert.equal(C['DNS-DKIMMC'].status, 'fail', 'mc1 only on safari.syn');
  const one = byId(MC.assess({ settings: { domains: ['safari.syn'], gateway: 'mimecast', mimecast_dkim_selectors: ['mc1'] }, dns, now: NOW }));
  for (const id of ['DNS-MX', 'DNS-SPF', 'DNS-DMARC', 'DNS-DKIM365', 'DNS-DKIMMC', 'DNS-MTASTS']) assert.equal(one[id].status, 'pass', id + ' ' + one[id].evidence.join(' '));
  const soft = byId(MC.assess({ settings: { domains: ['a.syn'] }, dns: { 'a.syn': { mx: [], spf: ['v=spf1 include:spf.protection.outlook.com include:eu._netblocks.mimecast.com ~all'], dmarc: ['v=DMARC1; p=quarantine'], dkim365: {}, dkimMc: {}, mtasts: [], tlsrpt: [] } }, now: NOW }));
  assert.equal(soft['DNS-SPF'].status, 'warn'); assert.equal(soft['DNS-DMARC'].status, 'warn', 'no rua'); assert.equal(soft['DNS-MX'].status, 'fail', 'no MX');
  const failing = byId(MC.assess({ settings: { domains: ['b.syn'] }, dns: { 'b.syn': { mx: { error: 'ETIMEOUT' }, spf: { error: 'ETIMEOUT' }, dmarc: [], dkim365: {}, dkimMc: {} } }, now: NOW }));
  assert.equal(failing['DNS-MX'].status, 'not_checked', 'a failed lookup is not a pass or a fail');
});

test('Exchange Online checks from the read-out; only known fields kept; Mimecast evidence; confirmations and acceptance', () => {
  const exo = MC.cleanReadout(READOUT);
  assert.ok(!JSON.stringify(exo).includes('should-not-be-kept') && !('extra' in exo), 'unknown fields are dropped');
  assert.throws(() => MC.cleanReadout({ foo: 1 }), /not a Sentra mail configuration read-out/);
  const mimecast = { connected: true, total: 900, types: { receipt: 600, 'url protect': 120, 'impersonation protect': 30 } };
  const C = byId(MC.assess({ settings: { domains: ['safari.syn', 'proj.syn'], gateway: 'mimecast' }, exo, mimecast, now: NOW }));
  assert.equal(C['EXO-AUTOFWD'].status, 'fail'); assert.equal(C['EXO-SMTPAUTH'].status, 'fail'); assert.equal(C['EXO-MODAUTH'].status, 'pass'); assert.equal(C['EXO-AUDIT'].status, 'pass');
  assert.equal(C['EXO-DKIM'].status, 'warn', 'proj.syn not signing'); assert.equal(C['EXO-INCONN'].status, 'warn', 'connector, but not locked down'); assert.equal(C['EXO-OUTCONN'].status, 'pass');
  assert.equal(C['EXO-ANTIPHISH'].status, 'warn'); assert.equal(C['EXO-EXTTAG'].status, 'pass');
  assert.equal(C['MC-LOGS'].status, 'pass'); assert.equal(C['MC-URL'].status, 'pass'); assert.equal(C['MC-ATT'].status, 'warn', 'no attachment protect events'); assert.equal(C['MC-IMP'].status, 'pass');
  assert.equal(C['MC-SPOOF'].status, 'not_checked'); assert.match(C['EXO-AUTOFWD'].fix.ps, /AutoForwardingMode Off/); assert.equal(C['EXO-AUTOFWD'].nca, '2-4-3-1');
  const conf = byId(MC.assess({ settings: { domains: [] }, confirms: { 'MC-SPOOF': { by: 'syed.syn', at: new Date(NOW - 10 * 864e5).toISOString(), note: 'checked in Mimecast' }, 'MC-ADMINMFA': { by: 'syed.syn', at: new Date(NOW - 200 * 864e5).toISOString() } }, now: NOW }));
  assert.equal(conf['MC-SPOOF'].status, 'confirmed'); assert.equal(conf['MC-ADMINMFA'].status, 'not_checked', 'older than 180 days');
  const acc = MC.assess({ settings: { domains: ['safari.syn'] }, exo, accepts: { 'EXO-SMTPAUTH': { by: 'syed.syn', reason: 'scanner', until: '2027-01-01' } }, now: NOW });
  assert.ok(byId(acc)['EXO-SMTPAUTH'].accepted); assert.equal(byId(acc)['EXO-SMTPAUTH'].status, 'fail', 'accepted is never passed');
  assert.ok(acc.next.every((x) => x.id !== 'EXO-SMTPAUTH'), 'an accepted check is not in "next"'); assert.equal(acc.next[0].id, 'EXO-AUTOFWD', 'critical first');
  const empty = MC.assess({ now: NOW }); assert.ok(empty.insights.some((x) => /mail domains/.test(x)) && empty.checks.every((c) => ['not_checked', 'na'].includes(c.status)));
});

test('the read-out script is read-only: Get-* cmdlets only, no Set / New / Remove / Enable', () => {
  const code = MC.SCRIPT.split('\r\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  const cmds = (code.match(/\b[A-Z][a-z]+-[A-Za-z]+\b/g) || []).filter((c) => !/^(Select-Object|ForEach-Object|ConvertTo-Json|Set-Content|Get-Date|Connect-ExchangeOnline|Disconnect-ExchangeOnline)$/.test(c));
  assert.ok(cmds.length > 8 && cmds.every((c) => c.startsWith('Get-')), 'only Get-*: ' + cmds.filter((c) => !c.startsWith('Get-')).join(', '));
  assert.ok(!/Set-(?!Content)|New-|Remove-|Enable-|Disable-|Add-/.test(code.replace(/Set-Content/g, '')));
  assert.ok(!/password|secret/i.test(MC.SCRIPT));
});

async function setup(sdk) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mailcfg-')), state = await createState({ dir });
  const config = { m365: { internal_domains: ['safari.syn'] }, mimecast: { enabled: true }, netops: { ai: {} }, ai_limits: { per_user_hour: 100, per_user_day: 1000, daily_tokens: 1e9, max_prompt_chars: 1e6 } };
  Object.defineProperty(config, 'secrets', { value: { netops: { anthropic_api_key: 'sk-ant-synthetic' } }, enumerable: false });
  const search = { fetchEvents: async () => [{ fields: { mimecast_type: 'url protect' } }, { fields: { mimecast_type: 'receipt' } }] };
  const api = fakeApi({ realRanks: true }), deps = { state, config, log: { info() {}, warn() {}, error() {} }, dnsResolver: resolver(GOOD), search, anthropicSdk: sdk, now: () => NOW };
  MC.register(api, deps); return { api };
}
const call = (api, m, p, who, body) => api.call(m, '/api/soc/mail-config' + p, Object.assign({ body }, who));
const AD = { role: 'admin', user: 'syed.syn' }, OP = { role: 'operator', user: 'nora.syn' }, AN = { role: 'analyst', user: 'ana.syn' }, VW = { role: 'viewer', user: 'vera.syn' };

test('routes: roles, validation, check, upload, settings, confirm, accept; audit', async () => {
  const { api } = await setup();
  assert.equal((await call(api, 'GET', '', VW)).status, 403, 'a viewer does not see the configuration');
  let v = await call(api, 'GET', '', AN); assert.equal(v.status, 200); assert.deepEqual(v.body.settings.domains, ['safari.syn'], 'domains from the Microsoft 365 settings');
  assert.equal((await call(api, 'POST', '/check', AN)).status, 403);
  v = await call(api, 'POST', '/check', OP); assert.equal(v.status, 200, JSON.stringify(v.body)); assert.equal(byId(v.body)['DNS-MX'].status, 'pass'); assert.equal(byId(v.body)['MC-URL'].status, 'pass');
  assert.equal((await call(api, 'GET', '/script', OP)).status, 403); const sc = await call(api, 'GET', '/script', AD); assert.match(sc.body.script, /Get-HostedOutboundSpamFilterPolicy/);
  assert.equal((await call(api, 'POST', '/exo', OP, { readout: JSON.stringify(READOUT) })).status, 403);
  assert.equal((await call(api, 'POST', '/exo', AD, { readout: 'not json' })).status, 400); assert.equal((await call(api, 'POST', '/exo', AD, { readout: '{"a":1}' })).status, 400);
  const up = await call(api, 'POST', '/exo', AD, { readout: '\uFEFF' + JSON.stringify(READOUT) }); assert.equal(up.status, 200, JSON.stringify(up.body)); assert.equal(byId(up.body.view)['EXO-AUTOFWD'].status, 'fail');
  assert.equal((await call(api, 'PUT', '/settings', AD, { domains: ['not a domain'] })).status, 400); assert.equal((await call(api, 'PUT', '/settings', AD, { domains: ['safari.syn'], gateway: 'gmail' })).status, 400);
  assert.equal((await call(api, 'PUT', '/settings', AD, { domains: ['Safari.SYN', 'proj.syn'], mimecast_dkim_selectors: ['mc1'] })).body.domains.join(), 'safari.syn,proj.syn');
  assert.equal((await call(api, 'POST', '/confirm', AD, { check: 'EXO-SMTPAUTH', note: 'checked it' })).status, 400, 'an automatic check is not confirmed by hand');
  assert.equal((await call(api, 'POST', '/confirm', { role: 'admin', user: 'svc:bot' }, { check: 'MC-SPOOF', note: 'checked it' })).status, 403);
  assert.equal((await call(api, 'POST', '/confirm', AD, { check: 'MC-SPOOF', note: 'policy "Anti-spoof own domains" in Mimecast' })).status, 200);
  assert.equal((await call(api, 'POST', '/accept', AD, { check: 'EXO-SMTPAUTH', reason: 'the copier scans to mail, replaced in Q1', until: '2028-01-01' })).status, 400, 'at most a year');
  assert.equal((await call(api, 'POST', '/accept', AD, { check: 'EXO-AUTOFWD', reason: 'business needs it for now', until: '2027-06-01' })).status, 400, 'critical: at most three months');
  assert.equal((await call(api, 'POST', '/accept', AD, { check: 'EXO-MODAUTH', reason: 'nothing to accept here really', until: '2027-01-01' })).status, 409, 'a passing check is not accepted');
  assert.equal((await call(api, 'POST', '/accept', AD, { check: 'EXO-SMTPAUTH', reason: 'the copier scans to mail, replaced in Q1', until: '2027-03-01' })).status, 200);
  v = await call(api, 'GET', '', AN); assert.equal(byId(v.body)['MC-SPOOF'].status, 'confirmed'); assert.ok(byId(v.body)['EXO-SMTPAUTH'].accepted);
  for (const a of ['mail_config.check', 'mail_config.script', 'mail_config.exo_upload', 'mail_config.settings', 'mail_config.confirm', 'mail_config.accept']) assert.ok(api.audits.some((x) => x.action === a), a);
});

test('AI Configuration Assistant: read-only tools only; injected record text stays data; operator only', async () => {
  const prompts = []; let script = [];
  class Fake { constructor() { this.messages = { create: async (p) => { prompts.push(JSON.parse(JSON.stringify(p))); return script.shift(); } }; } }
  const { api } = await setup(Fake); await call(api, 'POST', '/check', OP);
  const use = (id, name, input) => ({ type: 'tool_use', id, name, input });
  script = [{ stop_reason: 'tool_use', usage: {}, content: [use('a', 'checks', { filter: 'fail' }), use('b', 'set_dmarc', { policy: 'none' })] }, { stop_reason: 'end_turn', usage: {}, content: [{ type: 'text', text: 'Fix SMTP AUTH first.' }] }];
  assert.equal((await call(api, 'POST', '/ask', AN, { question: 'what first?' })).status, 403);
  const r = await call(api, 'POST', '/ask', OP, { question: 'What should I fix first?' }); assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(prompts[0].tools.map((t) => t.name), ['summary', 'checks'], 'no tool that changes anything');
  const sent = JSON.stringify(prompts[1].messages); assert.match(sent, /untrusted source=\\"tool:checks/); assert.match(sent, /only read the checks/);
  assert.match(prompts[0].system, /change nothing/); assert.ok(api.audits.some((x) => x.action === 'mail_config.ask'));
});

test('a domain added after the last DNS check shows "not checked", never an error (regression)', () => {
  const v = MC.assess({ settings: { domains: ['safari.syn', 'new.syn'] }, dns: { 'safari.syn': { mx: [{ priority: 1, exchange: 'eu-smtp-inbound-1.mimecast.com' }], spf: [], dmarc: [], dkim365: {}, dkimMc: {} } }, now: NOW });
  assert.ok(byId(v)['DNS-MX'].evidence.some((e) => /new\.syn: not checked yet/.test(e)));
});
