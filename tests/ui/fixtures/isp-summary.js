// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// ISP load summary (GET /api/soc/netops/isp-load/summary, engine/netops/isp-load.js shape) - SYNTHETIC counts and ISP link names only,
// for the page tests of Operations Command, Network Estate, AI SOC Engineer and the Executive Dashboard. No user name ever.
const isView = (o) => Object.assign({ configured: true, at: new Date().toISOString(), page: 'isp-load.html', busy_pct: 80, forecast_days: 30, connect: [], note: 'Counts and ISP links only - no user name.',
  kpis: Object.assign({ fortigates: 1, links: 2, up: 2, down: 0, unknown: 0, out_of_sla: 0, saturated: 0, imbalanced: 0, failover_seen: 0, forecasts: 0, judged: 2, busiest: { id: 'FGT-SYN-01/wan1', name: 'ISP-SYN fibre', fortigate: 'FGT-SYN-01', pct: 42, of: 'contract' }, users_online: 3 }, (o || {}).kpis || {}),
  links: (o || {}).links || [{ id: 'FGT-SYN-01/wan1', fortigate: 'FGT-SYN-01', interface: 'wan1', isp_name: 'ISP-SYN fibre', state: 'up', util_pct: 42, util_of: 'contract', flags: [] },
    { id: 'FGT-SYN-01/wan2', fortigate: 'FGT-SYN-01', interface: 'wan2', isp_name: 'ISP-SYN lte', state: 'up', util_pct: 12, util_of: 'contract', flags: [] }],
  findings: (o || {}).findings || [] }, (o || {}).top || {});
// saturated + forecast: one link at 96 %, reaching 90 % in about 12 days
const isBad = (name) => isView({ kpis: { saturated: 1, forecasts: 1, out_of_sla: 1, busiest: { id: 'FGT-SYN-01/wan1', name: name || 'ISP-SYN fibre', fortigate: 'FGT-SYN-01', pct: 96, of: 'contract' } },
  links: [{ id: 'FGT-SYN-01/wan1', fortigate: 'FGT-SYN-01', interface: 'wan1', isp_name: name || 'ISP-SYN fibre', state: 'up', util_pct: 96, util_of: 'contract', flags: ['saturated', 'out_of_sla'] },
    { id: 'FGT-SYN-01/wan2', fortigate: 'FGT-SYN-01', interface: 'wan2', isp_name: 'ISP-SYN lte', state: 'up', util_pct: 12, util_of: 'contract', flags: [] }],
  findings: [{ kind: 'saturated', severity: 'high', link: 'FGT-SYN-01/wan1', title: (name || 'ISP-SYN fibre') + ' (FGT-SYN-01/wan1) at 96 % (95th percentile) of its contracted bandwidth' },
    { kind: 'forecast', severity: 'medium', link: 'FGT-SYN-01/wan1', title: (name || 'ISP-SYN fibre') + ' reaches 90 % in about 12 days' }] });
const isNone = () => ({ configured: false, at: new Date().toISOString(), page: 'isp-load.html', links: [], findings: [], note: 'No ISP link read yet.',
  kpis: { fortigates: 0, links: 0, up: 0, down: 0, unknown: 0, out_of_sla: 0, saturated: 0, imbalanced: 0, failover_seen: 0, forecasts: 0, judged: 0, busiest: null, users_online: null },
  connect: [{ id: 'logs', text: 'Send the FortiGate traffic logs with "Log Allowed Traffic: All Sessions".' }, { id: 'poll', text: 'Add the SD-WAN read key or poll the FortiGate.' }] });
module.exports = { isView, isBad, isNone };
