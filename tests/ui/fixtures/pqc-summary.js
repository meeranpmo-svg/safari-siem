// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// Post-quantum readiness summary (GET /api/itam/certs/pqc/summary, engine/pqc.js shape) - SYNTHETIC counts only, for the page tests
// of Operations Command, Network Estate, AI SOC Engineer and the CIO / CISO Dashboards.
const pqView = (o) => Object.assign({ at: new Date().toISOString(), read: true, assets: { total: 40, read: 34, not_read: 5, managed: 1 }, pct: { vulnerable: 70.5, hybrid: 15.4, pq: 0, not_read: 14.1 },
  high_priority_vulnerable: 0, long_lifetime_vulnerable: 3, tls: { endpoints: 12, graded: 11, not_graded: 1, A: 6, B: 5, C: 0, F: 0, legacy_tls: 0, hybrid_pq: 2 }, roadmap: { phase: 1, name: 'Inventory', progress: 66.7, of: 5 }, sources_not_read: 2, internet_vulnerable: 2, vendor_support: { products: 8, recorded: 5, missing: 3 },
  network: { ipsec: { tunnels: 4, read: 4, classical_only: 3, hybrid: 1 }, ssh: { services: 6, read: 5, by_host_key: { rsa: 3, ed25519: 2 }, hybrid_kex: 1, kex_not_read: 2 } }, guidance: '' }, o || {});
const pqBad = () => pqView({ high_priority_vulnerable: 4, tls: { endpoints: 12, graded: 11, not_graded: 1, A: 5, B: 3, C: 1, F: 2, legacy_tls: 3, hybrid_pq: 0 } });
const pqNone = () => pqView({ read: false, assets: { total: 0, read: 0, not_read: 0, managed: 0 }, pct: null, high_priority_vulnerable: null, long_lifetime_vulnerable: null,
  tls: { endpoints: 0, graded: 0, not_graded: 0, A: null, B: null, C: null, F: null, legacy_tls: null, hybrid_pq: null }, roadmap: null, internet_vulnerable: null, vendor_support: null, network: { ipsec: null, ssh: null },
  guidance: 'Nothing read yet - run a TLS scan on Certificates -> TLS checks, and connect the SIEM (FortiGate, SSH host keys), Azure Cloud Servers and the Windows agent on the CA.' });
module.exports = { pqView, pqBad, pqNone };
