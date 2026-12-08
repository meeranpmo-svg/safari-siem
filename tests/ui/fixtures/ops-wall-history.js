// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The Operations Wall history (GET /api/itam/ops-wall/history, backend/itam/engine/ops-wall.js shape) - SYNTHETIC counts only, for the
// page tests of Infra Command, the Servers dashboard and Network Estate.
//   owHist({hours, spike, empty})  hourly buckets ending now, a steady base per metric; spike = a metric id whose latest hour jumps far
//                                   above its base (or below, for a metric that is bad when it falls); empty = answered, nothing sampled
const H = 3600000;
const M = {
  platform: ['Platform health', 'down', 92], platform_issues: ['Platform issues', 'up', 2],
  fw_down: ['FortiGates down', 'up', 0], fw_attention: ['FortiGates needing attention', 'up', 2], links_down: ['WAN links down', 'up', 1],
  nac_risky: ['Endpoints at risk', 'up', 6], ndr_high: ['NDR high detections', 'up', 1],
  hv_high: ['Hyper-V high findings', 'up', 1], hv_stale: ['Hyper-V hosts not reporting', 'up', 0],
};
function owHist(o) {
  o = o || {}; const n = o.hours == null ? 168 : o.hours, t1 = Math.floor(Date.now() / H) * H, B = Array.from({ length: n }, (_, i) => t1 - (n - 1 - i) * H);
  const series = {}, labels = {}, bad_when = {};
  for (const id of Object.keys(M)) {
    const [l, bw, base] = M[id]; labels[id] = l; bad_when[id] = bw;
    series[id] = B.map((t, i) => (o.empty ? null : o.spike === id && i === n - 1 ? (bw === 'down' ? Math.max(0, base - 40) : base + 9) : base + (i % 4 === 0 ? 1 : 0)));
  }
  return { at: new Date().toISOString(), days: Math.max(1, Math.ceil(n / 24)), step: 'hour', buckets: B.map((t) => new Date(t).toISOString()), samples: B.map(() => (o.empty ? 0 : 6)),
    series, labels, bad_when, total_samples: o.empty ? 0 : n * 6 };
}
module.exports = { owHist };
