// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// engine/pyengine.js pools (from the field: pages that need Python hung while Asset Discovery read devices - discovery's
// multi-minute device reads held every place of the one engine-wide pool). Discovery uses the background pool; a page read in
// the default pool never waits behind it. Stand-in "Python" executables (shell scripts) answer the JSON protocol.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createPyEngine, _pools } = require('../engine/pyengine');

test('a page read is not queued behind discovery: discovery has its own pool', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'itam-py-')), slow = path.join(dir, 'slow-py'), fast = path.join(dir, 'fast-py');
  fs.writeFileSync(slow, '#!/bin/sh\ncat >/dev/null; sleep 2; echo \'{"ok": true, "who": "discovery"}\'\n', { mode: 0o755 });
  fs.writeFileSync(fast, '#!/bin/sh\ncat >/dev/null; echo \'{"ok": true, "who": "page"}\'\n', { mode: 0o755 });
  const disc = createPyEngine({ python: slow, exact: true, timeoutMs: 10000, pool: 'background', resident: false });
  const page = createPyEngine({ python: fast, timeoutMs: 10000, resident: false });
  const running = [1, 2, 3, 4, 5, 6].map(() => disc.callOnce('discovery.collect', {}));   // more discovery reads than any pool has places
  await new Promise((r) => setTimeout(r, 100));
  const t0 = Date.now(), a = await page.callOnce('lifecycle.assess', {}), ms = Date.now() - t0;
  assert.equal(a.who, 'page'); assert.ok(ms < 1500, 'the page read answered without waiting for discovery (' + ms + ' ms)');
  assert.ok(_pools.background.active <= _pools.background.max, 'discovery stays within its own pool');
  const all = await Promise.all(running); assert.ok(all.every((x) => x.who === 'discovery'), 'the discovery reads all finish');
});
