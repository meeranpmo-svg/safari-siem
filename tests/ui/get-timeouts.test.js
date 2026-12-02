// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// GET timeouts below nginx's proxy_read_timeout (120 s): a browser timeout above it never fires - nginx answers 504 first - so a
// read that hangs keeps the page on "Loading" for minutes and holds one of the browser's connections. These pages' request
// helpers give a GET 45 s; only writes / jobs keep their long limit. A static check of the helpers (no browser needed).
const fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const PAGES = ['business-services', 'ai-ciso', 'backup', 'storage', 'virtualization', 'support-contracts', 'db-servers', 'domains', 'exchange-hybrid',
  'reconcile', 'fortigate-admin', 'executive-dashboard', 'db-morning', 'ai-soc-analyst', 'h3c-switches', 'network-map', 'network-estate', 'connections',
  'end-user-devices'];
for (const pg of PAGES) {
  const s = fs.readFileSync(path.join(DASH, pg + '.html'), 'utf8');
  // every "x.timeout = N" (fixed) and "x.timeout = m === 'GET' ? G : W" (split) in the page
  const fixed = [...s.matchAll(/\.timeout\s*=\s*(\d+)\s*;/g)].map((m) => +m[1]);
  const split = [...s.matchAll(/\.timeout\s*=\s*\w+\s*===\s*'GET'\s*\?\s*(\d+)\s*:\s*(\d+)/g)].map((m) => +m[1]);
  // a fixed limit above 120 s is allowed only on a request that is never a GET (a write or a job)
  const longFixed = [...s.matchAll(/\.timeout\s*=\s*(\d+)\s*;/g)].filter((m) => +m[1] > 120000 && !/open\(\s*'(POST|PUT|PATCH|DELETE)'/.test(s.slice(Math.max(0, m.index - 250), m.index))).map((m) => +m[1]);
  ok(split.every((v) => v <= 60000), pg + ': GET limit of the request helper at most 60 s: ' + split.join(','));
  ok(!longFixed.length, pg + ': no GET with a limit above 120 s: ' + longFixed.join(','));
  ok(fixed.length + split.length > 0, pg + ': the page sets its limits');
}
console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' GET timeout checks');
process.exit(bad ? 1 : 0);
