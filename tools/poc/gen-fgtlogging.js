#!/usr/bin/env node
// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * gen-fgtlogging.js - writes ui/vendor/zyb-poc-fgtlogging.js: the POC data of FortiGate Traffic Logging (fortigate-logging.html), made by
 * the REAL analysis (backend/siem engine/netops/fgt-logging.js analyse) over a SYNTHETIC estate - the head office FortiGate whose rules
 * to the domain controllers log security events only, a data centre FortiGate that logs everything, a project-site FortiGate sending
 * only security events, a standalone branch whose logs never arrive. Every name and address is invented.
 *   node tools/poc/gen-fgtlogging.js
 */
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '../..'), FL = require(path.join(ROOT, 'backend/siem/engine/netops/fgt-logging.js'));
const NOW = Date.parse('2026-11-28T09:00:00Z');
const P = (id, name, src, dst, dstaddr, svc, log, extra) => Object.assign({ policyid: id, name, status: 'enable', action: 'accept', srcintf: [{ name: src }], dstintf: [{ name: dst }], srcaddr: [{ name: 'all' }], dstaddr: dstaddr.map((n) => ({ name: n })), service: svc.map((n) => ({ name: n })), logtraffic: log }, extra || {});
const OBJ = { address: [{ name: 'DC-01', subnet: '10.20.0.10 255.255.255.255' }, { name: 'DC-02', subnet: '10.20.0.11 255.255.255.255' }, { name: 'DC-03', subnet: '10.20.0.12 255.255.255.255' }, { name: 'Servers-VLAN', subnet: '10.20.0.0 255.255.255.0' }, { name: 'Users-VLAN', subnet: '10.40.0.0 255.255.0.0' }, { name: 'erp.poc', type: 'fqdn', fqdn: 'erp.safari.poc' }],
  addrgrp: [{ name: 'Domain-Controllers', member: [{ name: 'DC-01' }, { name: 'DC-02' }, { name: 'DC-03' }] }],
  service: [{ name: 'LDAPS', 'tcp-portrange': '636' }, { name: 'LDAP', 'tcp-portrange': '389' }, { name: 'GC-SSL', 'tcp-portrange': '3269' }, { name: 'Kerberos', 'tcp-portrange': '88', 'udp-portrange': '88' }, { name: 'HTTPS', 'tcp-portrange': '443' }, { name: 'RDP', 'tcp-portrange': '3389' }],
  service_group: [{ name: 'AD-Services', member: [{ name: 'LDAP' }, { name: 'LDAPS' }, { name: 'GC-SSL' }, { name: 'Kerberos' }] }] };
const dev = (name, model, via, policies, faz, syslog, extra) => Object.assign({ dev: { name, model, via, adom: via === 'direct' ? '' : 'root', package: via === 'direct' ? '' : name + '-PKG' }, unread: {}, sections: Object.assign({}, OBJ, { policies, faz, syslog, log_setting: {} }) }, extra || {});
const devices = [
  dev('FGT-HQ-POC', 'FG-400F', 'fortimanager', [P(12, 'Users to AD', 'users', 'servers', ['Domain-Controllers'], ['AD-Services'], 'utm'), P(13, 'FortiGate LDAP to DCs', 'mgmt', 'servers', ['DC-01', 'DC-02'], ['LDAPS'], ''), P(14, 'Users to servers HTTPS', 'users', 'servers', ['Servers-VLAN'], ['HTTPS'], 'all'),
    P(15, 'Admins RDP', 'admins', 'servers', ['Servers-VLAN'], ['RDP'], 'all'), P(16, 'Users to ERP', 'users', 'wan', ['erp.poc'], ['HTTPS'], 'utm'), P(17, 'Guest internet', 'guest', 'wan', ['all'], ['HTTPS'], 'disable'), P(18, 'Old migration rule', 'users', 'servers', ['Domain-Controllers'], ['ALL'], 'utm', { status: 'disable' })], { status: 'enable', server: '10.20.0.40' }, { status: 'enable', server: '10.0.1.49', port: 514 }),
  dev('FGT-DC-POC', 'FG-600F', 'fortimanager', [P(3, 'Servers east-west', 'servers', 'servers', ['all'], ['ALL'], 'all'), P(4, 'Backup', 'servers', 'backup', ['all'], ['ALL'], 'all')], { status: 'enable', server: '10.20.0.40' }, { status: 'enable', server: '10.0.1.49', port: 514 }),
  dev('FGT-SITE-POC', 'FG-100F', 'fortimanager', [P(5, 'Site users to HQ', 'users', 'vpn', ['all'], ['ALL'], 'utm'), P(6, 'Site internet', 'users', 'wan', ['all'], ['HTTPS'], 'utm')], { status: 'enable', server: '10.20.0.40' }, { status: 'disable' }),
  dev('FGT-BR-POC', 'FG-60F', 'direct', [P(2, 'Branch to HQ', 'lan', 'vpn', ['Domain-Controllers'], ['LDAPS', 'Kerberos'], 'utm'), P(3, 'Branch internet', 'lan', 'wan', ['all'], ['HTTPS'], 'all')], { status: 'disable' }, { status: 'enable', server: '10.0.1.49', port: 514 }),
];
const arrived = { 'FGT-HQ-POC': { traffic: 41200, other: 1880 }, 'FGT-DC-POC': { traffic: 230500, other: 640 }, 'FGT-SITE-POC': { traffic: 0, other: 310 } };
const watch = [{ value: '10.20.0.10', label: 'dc01.safari.poc (10.20.0.10)' }, { value: '10.20.0.11', label: 'dc02.safari.poc (10.20.0.11)' }, { value: '10.20.0.12', label: 'dc03.safari.poc (10.20.0.12)' }];
const fleet = [{ name: 'FGT-HQ-POC', site: 'Head office' }, { name: 'FGT-DC-POC', site: 'Data centre' }, { name: 'FGT-SITE-POC', site: 'Project site (Jubail)' }, { name: 'FGT-BR-POC', site: 'Branch (Dammam)' }];
const v = FL.analyse({ devices, arrived, watch, ports: FL.LDAP_PORTS, platformIp: '10.0.1.49', fleet, now: NOW });
Object.assign(v, { by: 'nora.poc', siem_error: null, settings: { watch: [], ports: FL.LDAP_PORTS, use_dcs: true }, watch_resolved: watch.map((w) => w.label), fortimanager: { enabled: true, fortimanager: true }, note: 'POC: illustrative FortiGates, rules and figures (synthetic).' });
const out = '// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.\n'
  + '/* zyb-poc-fgtlogging.js - GENERATED by tools/poc/gen-fgtlogging.js (the real analysis over a SYNTHETIC estate) - do not edit by hand. POC mode only. */\n'
  + '(function () {\n  var V = ' + JSON.stringify(v) + ';\n'
  + '  window.ZYB_POC = (window.ZYB_POC || []).concat([{ re: /^\\/api\\/soc\\/netops\\/fgt-logging$/, pages: [\'fortigate-logging.html\'], data: function () { return V; } }]);\n})();\n';
fs.writeFileSync(path.join(ROOT, 'ui/vendor/zyb-poc-fgtlogging.js'), out);
console.log('wrote ui/vendor/zyb-poc-fgtlogging.js: ' + v.kpis.devices + ' FortiGates, ' + v.kpis.watched_bad + ' watched rules not logging all, ' + v.kpis.utm + ' security-only, ' + v.kpis.nothing_arriving + ' silent');
