// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Azure Cloud Servers' summary (GET /api/itam/azure-cloud/summary) in the engine's shape, SYNTHETIC counts, for the page tests of the
// pages that show Azure status (Network Estate, the Executive and CIO dashboards, H3C Switch Manager, the AI SOC engineer). The only
// names are Azure resource names - here hostile ones, which must stay text.
const HOST_VM = 'vm-<img src=x onerror="window.__xss=1">', HOST_NSG = 'nsg-<b onclick="window.__xss=2">x</b>', HOST_SUB = 'sub-<script>window.__xss=3</script>';
const azView = (o) => Object.assign({ connected: true, read: true, page: 'azure-cloud.html', at: new Date(Date.now() - 3600000).toISOString(), connect: { done: true, current: null, current_label: null, failing: [] },
  errors: [{ section: 'defender', error: 'authz' }], approvals_waiting: { plans: 1, power: 1 }, plans: { waiting: 1, done_month: 2, verified_month: 1 }, history: null,
  vms: { total: 4, running: 2, stopped: 1, deallocated: 1, other: 0 }, risk: { high: 1, medium: 1, low: 2 }, backup: { protected: 2, old: 0, none: 1, failed: 1 },
  patches: { critical: 1, security: 1, current: 1, not_assessed: 1 }, defender: null, ports: { vms: 1, internet: 1 },
  cost: { orphan_disks: 2, orphan_ips: 1, stopped_billed: 1, rightsize: 1, advisor_savings: 120, currency: 'USD' }, not_in_register: 2,
  network: { egress: { state: 'fail', at: new Date(Date.now() - 7200000).toISOString(), hosts: [{ host: 'login.microsoftonline.com', state: 'pass', code: 'open' }, { host: 'management.azure.com', state: 'fail', code: 'tls' }] },
    public_ip_vms: 1, orphan_ips: 1, vnets: 2, regions: [{ region: 'uaenorth', vms: 3, vnets: 1 }, { region: 'westeurope', vms: 1, vnets: 1 }],
    open_ports: [{ vm: HOST_VM, port: 3389, label: 'RDP', nsg: HOST_NSG, rule: 'allow-rdp', internet: true }], hybrid: { state: 'not read', why: 'VPN / ExpressRoute gateways are not part of the Azure read' } },
  subscriptions: { total: 2, reader_missing: 1, reader_ok: 1, reader_checked: true, by_subscription: [{ name: HOST_SUB, vms: 4, running: 2, high: 1, reader: 'yes' }, { name: 'Dev (synthetic)', vms: 0, running: 0, high: 0, reader: 'no' }] } }, o || {});
const azClean = () => azView({ ports: { vms: 0, internet: 0 }, patches: { critical: 0, security: 0, current: 4, not_assessed: 0 }, backup: { protected: 4, old: 0, none: 0, failed: 0 }, risk: { high: 0, medium: 0, low: 4 }, errors: [],
  approvals_waiting: { plans: 0, power: 0 }, cost: { orphan_disks: 0, orphan_ips: 0, stopped_billed: 0, rightsize: 0, advisor_savings: 0, currency: null }, vms: { total: 4, running: 4, stopped: 0, deallocated: 0, other: 0 },
  subscriptions: { total: 1, reader_missing: 0, reader_ok: 1, reader_checked: true, by_subscription: [{ name: 'Prod (synthetic)', vms: 4, running: 4, high: 0, reader: 'yes' }] }, defender: { vms_unhealthy: 0, findings: 0, high: 0 }, not_in_register: 0 });
const azNotConnected = () => ({ connected: false, read: false, at: null, vms: null, connect: { done: false, current: 'app' }, errors: [], approvals_waiting: { plans: 0, power: 0 }, network: { egress: null, hybrid: { state: 'not read' } } });
module.exports = { azView, azClean, azNotConnected, HOST_VM, HOST_NSG, HOST_SUB };
