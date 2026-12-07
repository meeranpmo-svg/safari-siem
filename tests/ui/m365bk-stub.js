// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Page-test helpers for the Microsoft 365 backup cards (Operations Command, Network Estate, AI SOC engineer):
//   m365View(o)   GET /api/itam/m365-backup/summary in the engine's shape (engine/m365-backup.js summary()) - SYNTHETIC counts; a storage
//                 target label carries markup to prove it stays text
//   offOrgJs()    a scratch copy of vendor/zyb-org.js for an organisation whose brand does NOT switch Microsoft 365 Backup on (brand.json
//                 without modules_on, built by apply-brand --brand / --ui-out into a temp folder - the committed brand files are untouched)
const fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process');
const ROOT = path.resolve(__dirname, '../..');
const NOW = new Date().toISOString(), H = 36e5;
function m365View(o) {
  return Object.assign({ module: 'm365-backup', at: NOW, configured: true, setup: { backup_app: true, restore_app: true, targets: 2, veeam: true }, note: '',
    coverage: [{ workload: 'mail', label: 'Mailboxes', total: 120, native: 100, veeam: 4, both: 12, none: 4, protected_pct: 97 }, { workload: 'onedrive', label: 'OneDrive', total: 118, native: 110, veeam: 0, both: 8, none: 0, protected_pct: 100 }, { workload: 'sharepoint', label: 'SharePoint', total: 30, native: 28, veeam: 0, both: 0, none: 2, protected_pct: 93 }],
    protected_pct: 98,
    rpo: [{ workload: 'mail', hours: 9.5, target_hours: 24, ok: true }, { workload: 'onedrive', hours: 10, target_hours: 24, ok: true }, { workload: 'sharepoint', hours: 11, target_hours: 24, ok: true }],
    last_runs: [{ workload: 'mail', state: 'ok', at: new Date(Date.now() - 9 * H).toISOString(), failed_scopes: 0, mbps: 42.5 }, { workload: 'onedrive', state: 'ok', at: NOW, failed_scopes: 0, mbps: 61 }, { workload: 'sharepoint', state: 'ok', at: NOW, failed_scopes: 0, mbps: null }],
    failed_scopes: 0, failing_scopes: 0,
    storage: [{ id: 'nas1', label: 'NAS-SYN <img src=x onerror=window.__xss=1>', kind: 'local', role: 'primary', reach: 'ok', used_bytes: 4e12, free_bytes: 6e12, capacity_bytes: 1e13, days_to_full: 200, immutable: false },
      { id: 's3a', label: 'S3-SYN', kind: 's3', role: 'copy', reach: 'ok', used_bytes: 4e12, free_bytes: null, capacity_bytes: null, days_to_full: null, immutable: true }],
    ratios: { dedup: 1.8, compression: 1.4 }, restore_test: { state: 'passed', at: NOW, sampled: 20, failed: 0 },
    anomalies: { open: 0, worst: null, latest: [] }, approvals_waiting: 0, veeam: { set: true, connected: true, failures: 0, error: false, at: NOW },
    network: { egress: { graph: 'ok', login: 'ok', at: NOW }, targets: [{ id: 'nas1', label: 'NAS-SYN <img src=x onerror=window.__xss=1>', kind: 'local', reach: 'ok', at: NOW }, { id: 's3a', label: 'S3-SYN', kind: 's3', reach: 'ok', at: NOW }],
      throughput: [{ workload: 'mail', mbps: 42.5 }, { workload: 'onedrive', mbps: 61 }, { workload: 'sharepoint', mbps: null }], window: { start: 20, end: 6 }, business_hours: { start: 7, end: 18 }, window_overlaps_business: false, best_window_utc: { start: 21, end: 3, throttle_rate: 0.01, mbps: 55 } },
    page: 'm365-backup.html' }, o || {});
}
let OFF = null;
function offOrgJs() {
  if (OFF) return OFF;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'brand-m365off-')), raw = JSON.parse(fs.readFileSync(path.join(ROOT, 'brand/brand.json'), 'utf8'));
  delete raw.modules_on; fs.copyFileSync(path.join(ROOT, 'brand', raw.logo), path.join(dir, raw.logo)); fs.writeFileSync(path.join(dir, 'brand.json'), JSON.stringify(raw));
  cp.execFileSync(process.execPath, [path.join(ROOT, 'tools/brand/apply-brand.js'), '--brand', path.join(dir, 'brand.json'), '--ui-out', path.join(dir, 'zyb-org.js')], { stdio: 'ignore' });
  OFF = fs.readFileSync(path.join(dir, 'zyb-org.js'));
  return OFF;
}
module.exports = { m365View, offOrgJs };
