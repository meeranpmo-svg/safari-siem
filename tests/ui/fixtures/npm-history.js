// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Network node history (GET /api/soc/netops/npm/history, engine/netops/npm-history.js shape) and an NPM summary (GET /api/soc/netops/npm)
// - SYNTHETIC counts only, for the page tests of NOC Overview, NOC Summary and the Network Dashboard.
//   npmHist({hours, spike, empty})  hourly buckets ending now; spike = the latest hour 9 nodes down against a steady 1;
//                                    empty = the endpoint answers but nothing was sampled (every value null)
const H = 3600000;
const LABELS = { up: 'Nodes up', warning: 'Nodes in warning', critical: 'Nodes down or critical', unknown: 'Nodes not polled yet', hot_interfaces: 'Interfaces at 70 % or more', total: 'Nodes managed' };
const BAD = { up: 'down', warning: 'up', critical: 'up', unknown: 'up', hot_interfaces: 'up', total: 'none' };
function npmHist(o) {
  o = o || {}; const n = o.hours == null ? 168 : o.hours, t1 = Math.floor(Date.now() / H) * H, B = Array.from({ length: n }, (_, i) => t1 - (n - 1 - i) * H);
  const v = (f) => B.map((t, i) => (o.empty ? null : f(i)));
  return { at: new Date().toISOString(), days: Math.max(1, Math.ceil(n / 24)), step: 'hour', buckets: B.map((t) => new Date(t).toISOString()), samples: B.map(() => (o.empty ? 0 : 6)), total_samples: o.empty ? 0 : n * 6,
    series: { up: v(() => 20), warning: v((i) => (i % 3 ? 1 : 2)), critical: v((i) => (o.spike && i === n - 1 ? 9 : 1)), unknown: v(() => 1), hot_interfaces: v(() => 2), total: v(() => 22) },
    labels: LABELS, bad_when: BAD, note: 'synthetic' };
}
const node = (id, name, vendor, state, extra) => Object.assign({ id, name, vendor, ip: '192.0.2.' + id.length, site: 'Riyadh HQ', role: 'access', state, reason: state === 'critical' ? 'ping: no reply' : '', response_ms: state === 'critical' ? null : 3, cpu: 30, mem: 40, model: '', last: Date.now() }, extra || {});
function npmView() {
  return { counts: { up: 2, warning: 1, critical: 1, unknown: 0, unpolled: 0 }, total: 4, polled: true, high_interfaces: 1, poller: { last_cycle_at: Date.now() },
    vendors: [{ vendor: 'Cisco IOS', count: 3, nodes: [node('sw1', 'CORE-SW1-SYN', 'cisco-ios', 'up', { role: 'core' }), node('sw2', 'ACC-SW2-SYN', 'cisco-ios', 'warning'), node('sw3', 'ACC-SW3-SYN', 'cisco-ios', 'critical')] },
      { vendor: 'Fortinet', count: 1, nodes: [node('fw1', 'FW-HQ-SYN', 'fortigate', 'up', { role: 'firewall' })] }],
    interfaces: [{ node: 'CORE-SW1-SYN', node_id: 'sw1', name: 'Po1', oper: 'up', rx: 82, tx: 20, util: 82, err_per_min: 0 }] };
}
module.exports = { npmHist, npmView };
