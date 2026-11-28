#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-m365mail.js - writes ui/vendor/zyb-poc-m365mail.js: the POC data of M365 Email Administration (m365-mail-admin.html), made by the
 * REAL analysis (backend/siem engine/collect/m365-mailadmin.js analyse) over a SYNTHETIC Exchange Online tenant - head office and site
 * mailboxes, shared mailboxes, two near their quota, leavers still licensed, a mailbox forwarding to a personal webmail address, a rule
 * deleting "invoice" mail, an Exchange incident, the mail flow. Every name and address is invented.   node tools/poc/gen-m365mail.js
 */
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), MA = require(path.join(ROOT, 'backend/siem/engine/collect/m365-mailadmin.js'));
let seed = 3; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const NOW = Date.parse('2026-11-28T09:00:00Z'), GB = 1073741824, D = (d) => new Date(NOW - d * 864e5).toISOString().slice(0, 10);
const FIRST = ['Ahmed', 'Fatimah', 'Khalid', 'Noura', 'Omar', 'Sara', 'Faisal', 'Huda', 'Majed', 'Reem', 'Turki', 'Lama', 'Yousef', 'Abeer', 'Saad', 'Hessa', 'Nasser', 'Amal', 'Bandar', 'Dana'];
const users = [], mailboxes = [];
FIRST.forEach((f, i) => { const upn = f.toLowerCase() + '.poc@safari.poc', id = '0000' + String(i + 10).padStart(4, '0') + '-aaaa-4bbb-8ccc-0000000000' + String(i + 10).padStart(2, '0');
  users.push({ id, userPrincipalName: upn, displayName: f + ' (POC)', mail: upn, accountEnabled: i !== 17, userType: 'Member' });
  const used = i === 2 ? 48.4 : i === 6 ? 41.2 : i === 9 ? 45 : 2 + rnd() * 25;
  mailboxes.push({ userPrincipalName: upn, displayName: f + ' (POC)', storageUsedInBytes: used * GB, prohibitSendQuotaInBytes: 49.5 * GB, itemCount: Math.round(used * 2100), hasArchive: i % 4 === 0, lastActivityDate: D(i === 12 || i === 15 ? 140 : i === 18 ? 95 : Math.floor(rnd() * 3)), recipientType: 'User' }); });
for (const [n, used] of [['accounts', 44.1], ['hr-requests', 12], ['it-support', 30.5], ['procurement', 9]]) mailboxes.push({ userPrincipalName: n + '@safari.poc', displayName: n + ' (shared, POC)', storageUsedInBytes: used * GB, prohibitSendQuotaInBytes: 49.5 * GB, hasArchive: false, lastActivityDate: D(0), recipientType: 'Shared' });
users.push({ id: '00009999-aaaa-4bbb-8ccc-000000009999', userPrincipalName: 'breakglass.poc@safari.poc', displayName: 'Break glass (POC)', mail: null, accountEnabled: true, userType: 'Member' });
const R = (id, name, actions, conditions) => ({ id, displayName: name, isEnabled: true, conditions: conditions || {}, actions });
const rulesByUser = {};
users.slice(0, 20).forEach((u, i) => { rulesByUser[u.id] = { at: new Date(NOW - 3600e3).toISOString(), rules: [R('AQAAAJ5dZ' + String(i).padStart(3, '0') + '=', 'Newsletters to folder', { moveToFolder: 'newsletters' }, { fromAddresses: [{ emailAddress: { address: 'news@vendor.poc' } }] })] }; });
rulesByUser[users[4].id].rules.push(R('AQAAAJ5dZF04=', '.', { forwardTo: [{ emailAddress: { address: 'omar.private.poc@gmail.com' } }] }));
rulesByUser[users[11].id].rules.push(R('AQAAAJ5dZD11=', 'cleanup', { delete: true }, { subjectContains: ['invoice', 'payment'] }));
rulesByUser[users[7].id].rules.push(R('AQAAAJ5dZT07=', 'To assistant', { forwardTo: [{ emailAddress: { address: 'lama.poc@safari.poc' } }] }));
const snap = { at: new Date(NOW).toISOString(), mailboxes, users, errors: {}, health: { status: 'serviceDegradation', issues: [{ id: 'EX912345', title: 'Some users may see delays receiving external mail (POC)', classification: 'incident', status: 'serviceDegradation', start: new Date(NOW - 5 * 3600e3).toISOString(), impact: 'Inbound mail from some external senders is delayed up to 30 minutes (POC).' }] } };
const mailflow = { days: 7, kpis: { total: 186420, inbound: 120300, outbound: 51200, internal: 14920, failed: 214, blocked_in: 9310 } };
const v = MA.analyse({ snap, rulesByUser, mailflow, internal: ['safari.poc'], now: NOW, role: 'admin', protectedAccounts: ['breakglass.poc@safari.poc'] });
v.connected = true; v.action_app = false; v.action_names = MA.ACTIONS; v.ai = { enabled: true };
v.actions = [{ id: 'MXA-00002', action: 'disable-rule', user_id: users[4].id, rule_id: 'AQAAAJ5dZF04=', label: users[4].userPrincipalName + ' - rule "."', upn: users[4].userPrincipalName, scope: 'eng:exchange', reason: 'forwards everything to a personal gmail - the user did not set it (POC)', status: 'proposed', risk: 'medium', proposed_by: 'ai:m365-admin', on_behalf_of: 'nora.poc', at: new Date(NOW - 1800e3).toISOString() },
  { id: 'MXA-00001', action: 'block-signin', user_id: users[17].id, label: users[17].userPrincipalName, upn: users[17].userPrincipalName, scope: 'eng:soc', reason: 'sign-ins from two countries within an hour (POC)', status: 'done', risk: 'high', proposed_by: 'omar.poc', decided_by: 'syed.poc', result: 'done in the admin centre: blocked and signed out (POC)', at: new Date(NOW - 86400e3).toISOString() }];
v.note = 'POC: illustrative mailboxes, rules and figures (synthetic). ' + v.note;
const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
  + '/* zyb-poc-m365mail.js - GENERATED by tools/poc/gen-m365mail.js (the real analysis over SYNTHETIC Exchange Online data) - do not edit by hand. POC mode only. */\n'
  + '(function () {\n  var V = ' + JSON.stringify(v) + ';\n'
  + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/soc\\/m365\\/mailadmin$/, pages: [\'m365-mail-admin.html\'], data: function () { return V; } }]);\n})();\n';
fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-m365mail.js'), out);
console.log('wrote ui/vendor/zyb-poc-m365mail.js: score ' + v.score + ', ' + v.kpis.mailboxes + ' mailboxes, ' + v.kpis.forwarding + ' forwarding, ' + v.findings.length + ' findings');
