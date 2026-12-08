// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * brand.js - the company identity this engine prints on reports, e-mails and prompts: name, Arabic name, short name,
 * domain, portal host, platform server address, logo, report header, sector and the frameworks that apply. One setting, never text in the code.
 * Read once at start: SENTRA_BRAND_FILE, then /etc/sentra/brand.json, then brand.default.json beside this file (written
 * by tools/brand/apply-brand.js from brand/brand.json). A broken server file is refused loudly, never half-used.
 */
const fs = require('fs'), path = require('path');
// modules made for one organisation: off by default, on only when the brand lists them in modules_on (the same list as brand/index.js)
const EXCLUSIVE = Object.freeze({ 'm365-backup': ['m365-backup'], 'ai-swarm': ['ai-security-swarm'] });
const BAD = /[<>&"'`\r\n]/, TEXT = ['name', 'short', 'name_ar', 'short_ar', 'domain', 'website', 'report_header', 'portal_host'];
function check(b, from) {
  if (!b || typeof b !== 'object') throw new Error('brand: ' + from + ' is not an object');
  for (const k of TEXT) {
    if (typeof b[k] !== 'string' || !b[k].trim()) throw new Error('brand: "' + k + '" is missing in ' + from);
    if (BAD.test(b[k])) throw new Error('brand: "' + k + '" in ' + from + ' may not contain < > & quotes or line breaks');
  }
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(b.domain)) throw new Error('brand: "domain" in ' + from + ' must be a plain DNS name');
  if (b.logo && !/^data:image\/(png|jpe?g|webp|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(b.logo)) throw new Error('brand: "logo" in ' + from + ' must be an image data URI');
  const out = Object.assign({}, b);
  out.upper = out.short.toUpperCase(); out.li_ar = 'ل' + out.short_ar; out.bi_ar = 'ب' + out.short_ar;
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(b.portal_host)) throw new Error('brand: "portal_host" in ' + from + ' must be a plain DNS name');
  if (b.platform_ip && !/^(\d{1,3}\.){3}\d{1,3}$/.test(b.platform_ip)) throw new Error('brand: "platform_ip" in ' + from + ' must be an IPv4 address or empty');
  // the platform server as people read it in instructions: its LAN address once set, otherwise the words
  out.platform_ip = out.platform_ip || ''; out.platform_addr = out.platform_ip || 'the platform server';
  out.logo = out.logo || ''; out.sector = String(out.sector || 'general');
  out.frameworks = Array.isArray(out.frameworks) ? out.frameworks.map(String) : [];
  out.modules_off = Array.isArray(out.modules_off) ? out.modules_off.map(String) : []; out.pages_off = Array.isArray(out.pages_off) ? out.pages_off.map(String) : [];
  // modules made for one organisation (EXCLUSIVE): OFF unless the brand switches them on by name (modules_on) - a brand file that
  // does not name them (any other organisation's /etc/sentra/brand.json) gets the module and its pages switched off
  out.modules_on = Array.isArray(out.modules_on) ? out.modules_on.map(String).filter((x) => /^[a-z0-9-]+$/.test(x)) : [];
  for (const [id, pages] of Object.entries(EXCLUSIVE)) if (!out.modules_on.includes(id)) { if (!out.modules_off.includes(id)) out.modules_off.push(id); for (const pg of pages) if (!out.pages_off.includes(pg)) out.pages_off.push(pg); }
  // pages_alt: the page that does the job of a switched-off page ({ "wireless": "h3c-wireless" }); ids only, never a loop
  const alt = out.pages_alt && typeof out.pages_alt === 'object' && !Array.isArray(out.pages_alt) ? out.pages_alt : {};
  out.pages_alt = {}; for (const [k, v] of Object.entries(alt)) if (/^[a-z0-9-]+$/.test(k) && typeof v === 'string' && /^[a-z0-9-]+$/.test(v) && k !== v) out.pages_alt[k] = v;
  // the domain as a regular-expression fragment, for mail and host checks
  const rx = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  out.domain_re = rx(out.domain); out.portal_host_re = rx(out.portal_host); out.platform_addr_re = rx(out.platform_addr);
  return out;
}
function load(env) {
  env = env || process.env;
  const tries = [env.SENTRA_BRAND_FILE, '/etc/sentra/brand.json', path.join(__dirname, 'brand.default.json')].filter(Boolean);
  for (const f of tries) {
    let raw;
    try { raw = fs.readFileSync(f, 'utf8'); } catch (e) { if (e.code === 'ENOENT' || e.code === 'EACCES') continue; throw e; }
    return check(JSON.parse(raw), f);
  }
  throw new Error('brand: no brand file found (run tools/brand/apply-brand.js)');
}
// a link to a page: the page itself, or - when the organisation switched it off (pages_off) and another page does its job -
// that page (built in: fortigate-fleet -> fortigate-admin, FortiGate Administration manages FortiGates without FortiManager;
// the brand's pages_alt adds its own). The query / #anchor stay. An alternative that is itself off is not used. Pages: zybPageFor.
const ALT_BUILT_IN = Object.freeze({ 'fortigate-fleet': 'fortigate-admin' });
function pageFor(h, b) {
  b = b || brand; const s = String(h == null ? '' : h), m = /^((?:[^?#]*\/)?)([a-z0-9-]+)\.html((?:[?#].*)?)$/.exec(s); if (!m) return s;
  const off = new Set((b.pages_off || []).map((x) => String(x).replace(/\.html$/, ''))), alt = Object.assign({}, ALT_BUILT_IN, b.pages_alt || {});
  let p = m[2], n = 0; while (off.has(p) && alt[p] && n++ < 4) p = alt[p];
  return p === m[2] || off.has(p) ? s : m[1] + p + '.html' + m[3];
}
const brand = load();
Object.defineProperty(brand, 'load', { value: load }); Object.defineProperty(brand, 'pageFor', { value: (h, b) => pageFor(h, b) }); Object.defineProperty(brand, 'ALT_BUILT_IN', { value: ALT_BUILT_IN }); Object.defineProperty(brand, 'check', { value: check }); Object.defineProperty(brand, 'EXCLUSIVE', { value: EXCLUSIVE });
module.exports = Object.freeze(brand);
