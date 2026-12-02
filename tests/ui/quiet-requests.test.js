// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Pages that show their own error for every API read mark the request quiet (x.zybQuiet = true), so vendor/zyb-errors.js does not
// put a second, generic message on top of the page's own. A static check of each XMLHttpRequest to /api/ on these pages.
const fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const PAGES = ['noc-overview', 'ai-team', 'my-work', 'applications', 'it-audit', 'ad-exchange', 'connections', 'server-availability', 'end-user-devices'];
for (const pg of PAGES) {
  const s = fs.readFileSync(path.join(DASH, pg + '.html'), 'utf8');
  const loud = [];
  for (const m of s.matchAll(/new XMLHttpRequest\(\)/g)) {
    const seg = s.slice(m.index, m.index + 400), open = /\.open\(([^)]*)\)/.exec(seg);
    if (!open || /whoami\.json/.test(open[1])) continue;   // the sign-in check: answered by the portal itself
    if (!/zybQuiet\s*=\s*true/.test(seg.slice(0, seg.indexOf('.send(') > 0 ? seg.indexOf('.send(') : 400))) loud.push(open[1].slice(0, 60));
  }
  ok(!loud.length, pg + ': every API request is quiet (the page shows the error): ' + loud.join(' | '));
}
console.log((bad ? 'FAILED ' : 'OK ') + (n - bad) + '/' + n + ' quiet request checks');
process.exit(bad ? 1 : 0);
