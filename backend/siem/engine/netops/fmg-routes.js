// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate fleet through FortiManager (netops/fmg.js):
 *   GET  {P}/fortimanager/settings           settings; keys only as set / not set; poll status                        admin
 *   PUT  {P}/fortimanager/settings           {enabled, base_url, adoms[], poll_min, tls_fingerprint, firmware_targets[],
 *                                             write_enabled, api_key?, write_key?}                                      admin
 *   POST {P}/fortimanager/check              the connection layer by layer: address, DNS, TCP, certificate, key, sign-in, fleet; kept  admin
 *   POST {P}/fortimanager/test               sign in, list ADOMs and devices (read key)                                admin
 *   POST {P}/fortimanager/poll               poll now                                                                 operator
 *   GET  {P}/fortimanager/fleet              KPIs, devices with health + findings (+ the HA findings of fgt-ha.js), models / firmware, SD-WAN links  viewer
 *   POST {P}/fortimanager/direct/peek         {name} | {host, port}: a standalone FortiGate's certificate to confirm (TLS only)  admin
 *   GET  {P}/fortimanager/setup?ip=&fleet=1  syslog / NetFlow / sFlow commands for a FortiGate (fleet=1 or no ip: a template), the operator
 *                                            SIEM's address towards it and its ports filled in (netops/fgt-setup.js)
 *   GET  {P}/fortimanager/devices/:id        one FortiGate                                                            viewer
 *   GET  {P}/fortimanager/changes            change plans                                                             viewer
 *   POST {P}/fortimanager/changes            propose {type, devices[], package?, version?, window?, policyid?, op?, reason} operator
 *   POST {P}/fortimanager/changes/:id/decide {decision, comment}  a different PERSON with the firewall scope  approve:eng:security
 *   POST {P}/fortimanager/changes/:id/run    install-package only, with the write key                                operator
 *   POST {P}/fortimanager/changes/:id/refresh follow the FortiManager task                                           operator
 *   POST {P}/fortimanager/changes/:id/done   {note}  a plan carried out in FortiManager by a person                   operator
 * Keys: secrets.json "fortimanager.api_key / write_key" (sealed at rest, write-only, never logged, never audited).
 */
const fs = require('node:fs');
const SF = require('../secretfile');
const { body, param } = require('../util/check');
const { HttpError, wrap, audit, prefixOf } = require('../soc/routeutil');
const { guard } = require('../util/errors');
const { createFmg, NAME, LIST_KINDS, URL_ACTIONS } = require('./fmg');
const { fortigateCommands } = require('./fgt-setup');

const FP = /^(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/;
function register(api, deps) {
  const P = prefixOf(deps), cfg = deps.config, writeJson = require('../onboard/store').writeJsonAtomic, log = deps.log || { info() {}, warn() {}, error() {} };
  if (!deps.state) throw new Error('fortimanager needs deps.state');
  const secretsObj = () => { if (!cfg.secrets) Object.defineProperty(cfg, 'secrets', { value: {}, writable: true, configurable: true }); return cfg.secrets; };
  const F = deps.fmg || createFmg({ config: cfg, secrets: secretsObj(), state: deps.state, log, transport: deps.fmgTransport, directTransport: deps.fortigateTransport, now: deps.now, tcpProbe: deps.fmgTcpProbe, tlsPeek: deps.fmgTlsPeek, resolve: deps.fmgResolve });
  deps.fmgApi = F;   // the route map and NAC read the fleet from here (netops/routemap.js)
  const sec = () => secretsObj().fortimanager || {};
  const read = (p) => { try { if (SF.isSecretsPath(p)) return SF.read(p) || {}; return JSON.parse(fs.readFileSync(p, 'utf8')); } catch (e) { if (e.code === 'ENOENT') return {}; throw new HttpError(500, `cannot read ${p}`); } };
  const view = () => { const c = cfg.fortimanager || {}; return { enabled: !!c.enabled, base_url: c.base_url || '', adoms: c.adoms || [], poll_min: c.poll_min || 10, tls_fingerprint: c.tls_fingerprint || '', firmware_targets: c.firmware_targets || [],
    write_enabled: !!c.write_enabled, api_key_set: !!sec().api_key, write_key_set: !!sec().write_key, status: F.status() }; };

  // the poll: every poll_min while enabled; reschedules in finally so one failure never stops it
  let timer = null, stopped = false;
  const loop = guard('netops.fortimanager.poll', async () => { const c = cfg.fortimanager || {}; if ((c.enabled && sec().api_key) || (c.direct || []).some((d) => d.enabled !== false)) await F.poll(); });
  function schedule(ms) { if (stopped || deps.noTimer) return; timer = setTimeout(async () => { try { await loop(); } finally { schedule(Math.max(5, (cfg.fortimanager || {}).poll_min || 10) * 60000); } }, ms); if (timer.unref) timer.unref(); }
  schedule(60000);
  if (deps.onShutdown) deps.onShutdown(() => { stopped = true; if (timer) clearTimeout(timer); });

  api.route('GET', `${P}/fortimanager/settings`, wrap(deps, 'admin', () => view()));
  api.route('PUT', `${P}/fortimanager/settings`, wrap(deps, 'admin', async (ctx) => {
    const b = body(ctx.body).bool('enabled').str('base_url', { max: 200 }).list('adoms', { max: 40, item: 'str', itemMax: 63 }).int('poll_min', { min: 5, max: 240 })
      .str('tls_fingerprint', { max: 100 }).list('firmware_targets', { max: 80, item: 'str', itemMax: 80 }).bool('write_enabled').str('api_key', { max: 300 }).str('write_key', { max: 300 }).done();
    const paths = cfg._paths || {}; if (!paths.config || !paths.secrets) throw new HttpError(409, 'config / secrets files not available');
    const c = Object.assign({}, cfg.fortimanager || {});
    if (b.base_url !== undefined) { const u = b.base_url.replace(/\/+$/, ''); if (u && !/^https:\/\/[A-Za-z0-9.-]+(?::\d{2,5})?$/.test(u)) throw new HttpError(400, 'base_url: https://<fortimanager address>[:port], nothing after it'); c.base_url = u; }
    if (b.adoms !== undefined) { const bad = b.adoms.filter((a) => !NAME.test(a)); if (bad.length) throw new HttpError(400, 'adoms: not an ADOM name: ' + bad.slice(0, 3).join(', ')); c.adoms = b.adoms; }
    if (b.poll_min !== undefined) c.poll_min = b.poll_min;
    if (b.tls_fingerprint !== undefined) { if (b.tls_fingerprint && !FP.test(b.tls_fingerprint)) throw new HttpError(400, 'tls_fingerprint: the SHA-256 fingerprint of the FortiManager certificate, AA:BB:… (32 pairs)'); c.tls_fingerprint = b.tls_fingerprint.toUpperCase(); }
    if (b.firmware_targets !== undefined) { const bad = b.firmware_targets.filter((t) => !/^[A-Za-z0-9 ._-]{2,40}=\d{1,2}\.\d{1,2}\.\d{1,3}$/.test(t)); if (bad.length) throw new HttpError(400, 'firmware_targets: model=version, for example FortiGate-60F=7.2.10: ' + bad.slice(0, 3).join(', ')); c.firmware_targets = b.firmware_targets; }
    for (const k of ['api_key', 'write_key']) if (b[k] !== undefined && /\s/.test(b[k])) throw new HttpError(400, k + ': no spaces');
    if (b.enabled !== undefined) c.enabled = b.enabled;
    if (b.write_enabled !== undefined) c.write_enabled = b.write_enabled;
    if (c.enabled && !c.base_url) throw new HttpError(400, 'base_url: needed to switch the FortiManager poll on');
    if (c.enabled && !(b.api_key || sec().api_key)) throw new HttpError(400, 'api_key: needed to switch the FortiManager poll on');
    if (c.write_enabled && !(b.write_key || sec().write_key)) throw new HttpError(400, 'write_key: needed to run approved changes');
    if (b.api_key && b.write_key && b.api_key === b.write_key) throw new HttpError(400, 'write_key: use a separate FortiManager API admin for changes, not the read key');
    const file = read(paths.config); file.fortimanager = Object.assign({}, file.fortimanager || {}, c); writeJson(paths.config, file); cfg.fortimanager = Object.assign(cfg.fortimanager || {}, c);
    if (b.api_key || b.write_key) { const s = read(paths.secrets), m = Object.assign({}, s.fortimanager || {}); if (b.api_key) m.api_key = b.api_key; if (b.write_key) m.write_key = b.write_key; s.fortimanager = m; writeJson(paths.secrets, s); secretsObj().fortimanager = Object.assign(secretsObj().fortimanager || {}, m); }
    audit(ctx, 'netops.fortimanager.config', c.base_url ? new URL(c.base_url).hostname : '', { enabled: !!c.enabled, adoms: (c.adoms || []).length, poll_min: c.poll_min || 10, pinned: !!c.tls_fingerprint, targets: (c.firmware_targets || []).length, write_enabled: !!c.write_enabled, api_key_changed: !!b.api_key, write_key_changed: !!b.write_key });
    return view();
  }));
  // standalone FortiGates (not in FortiManager), reached by a DDNS name or address: admin only; the API key is write-only
  const DHOST = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
  const dview = () => ((cfg.fortimanager || {}).direct || []).map((d) => Object.assign({}, d, { api_key_set: !!((sec().direct || {})[d.name]), write_key_set: !!((sec().direct_write || {})[d.name]) }));
  // the lists the platform may change (allow / block a website, an IP or an LDAP group): named by an administrator, one per object
  // remove the FortiManager connection itself (not only stop it): its address, ADOMs, pinned certificate, write switch and BOTH keys.
  // The firmware targets per model (they apply to standalone FortiGates too), the standalone FortiGates, the allow / block lists and the change history stay. Administrator only, audited.
  api.route('POST', `${P}/fortimanager/remove`, wrap(deps, 'admin', async (ctx) => {
    body(ctx.body).done();
    const paths = cfg._paths || {}; if (!paths.config || !paths.secrets) throw new HttpError(409, 'config / secrets files not available');
    const was = (cfg.fortimanager || {}).base_url || '';
    const file = read(paths.config), fm = Object.assign({}, file.fortimanager || {});
    for (const k of ['base_url', 'adoms', 'tls_fingerprint', 'ca_pem']) delete fm[k];
    fm.enabled = false; fm.write_enabled = false; file.fortimanager = fm; writeJson(paths.config, file);
    const live = cfg.fortimanager || (cfg.fortimanager = {}); for (const k of ['base_url', 'adoms', 'tls_fingerprint', 'ca_pem']) delete live[k]; live.enabled = false; live.write_enabled = false;
    const s2 = read(paths.secrets), m = Object.assign({}, s2.fortimanager || {}); delete m.api_key; delete m.write_key; s2.fortimanager = m; writeJson(paths.secrets, s2);
    const so = secretsObj(); if (so.fortimanager) { delete so.fortimanager.api_key; delete so.fortimanager.write_key; }
    audit(ctx, 'netops.fortimanager.remove', was ? (() => { try { return new URL(was).hostname; } catch (e) { return ''; } })() : '', { standalone_kept: (fm.direct || []).length });
    return { removed: true, standalone_kept: (fm.direct || []).length };
  }));
  api.route('GET', `${P}/fortimanager/access-lists`, wrap(deps, null, () => ({ lists: (cfg.fortimanager || {}).access_lists || [], kinds: LIST_KINDS, url_actions: URL_ACTIONS })));
  api.route('PUT', `${P}/fortimanager/access-lists`, wrap(deps, 'admin', async (ctx) => {
    const b = body(ctx.body).list('lists', { required: false, max: 40, def: [] }).done(), out = [], ids = new Set();
    for (const [i, x] of (b.lists || []).entries()) {
      if (!x || typeof x !== 'object' || Array.isArray(x)) throw new HttpError(400, `lists[${i}] must be an object`);
      for (const k of Object.keys(x)) if (!['id', 'label', 'kind', 'adom', 'target', 'ldap_server', 'default_action'].includes(k)) throw new HttpError(400, `lists[${i}].${String(k).slice(0, 20)} is not a field`);
      const id = String(x.id || '').trim().toLowerCase(), kind = String(x.kind || ''), adom = String(x.adom || ''), target = String(x.target == null ? '' : x.target).trim();
      if (!/^[a-z0-9][a-z0-9-]{1,39}$/.test(id) || ids.has(id)) throw new HttpError(400, `lists[${i}].id: 2-40 lower-case letters, digits or -, each once`);
      if (!LIST_KINDS[kind]) throw new HttpError(400, `lists[${i}].kind: one of ${Object.keys(LIST_KINDS).join(', ')}`);
      if (!NAME.test(adom)) throw new HttpError(400, `lists[${i}].adom: the ADOM name, or "standalone" for FortiGates without FortiManager`);
      if (kind === 'url' ? !/^\d{1,6}$/.test(target) : !NAME.test(target)) throw new HttpError(400, `lists[${i}].target: ` + (kind === 'url' ? 'the number (ID) of the web filter URL list in FortiManager' : 'the object name as FortiManager shows it'));
      if (kind === 'usergroup' && !NAME.test(String(x.ldap_server || ''))) throw new HttpError(400, `lists[${i}].ldap_server: the LDAP server name in FortiManager (User & Authentication → LDAP servers)`);
      if (x.default_action != null && !URL_ACTIONS.includes(x.default_action)) throw new HttpError(400, `lists[${i}].default_action: ${URL_ACTIONS.join(', ')}`);
      const label = String(x.label || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 80);
      ids.add(id); out.push(Object.assign({ id, kind, adom, target, label: label || target }, kind === 'usergroup' ? { ldap_server: String(x.ldap_server) } : {}, kind === 'url' && x.default_action ? { default_action: x.default_action } : {}));
    }
    const paths = cfg._paths || {}; if (!paths.config) throw new HttpError(409, 'config file not available');
    const file = read(paths.config); file.fortimanager = Object.assign({}, file.fortimanager || {}, { access_lists: out }); writeJson(paths.config, file);
    cfg.fortimanager = Object.assign(cfg.fortimanager || {}, { access_lists: out });
    audit(ctx, 'netops.fortimanager.access_lists', '', { lists: out.map((l) => l.id + ':' + l.kind + ':' + l.adom + '/' + l.target) });
    return { lists: out };
  }));
  api.route('GET', `${P}/fortimanager/direct`, wrap(deps, 'admin', () => ({ devices: dview() })));
  api.route('PUT', `${P}/fortimanager/direct/:name`, wrap(deps, 'admin', async (ctx) => {
    const name = String(ctx.params.name || ''); if (!NAME.test(name)) throw new HttpError(400, 'name: the FortiGate name (letters, digits, - . _)');
    const b = body(ctx.body).str('host', { required: true, max: 253 }).int('port', { min: 1, max: 65535, def: 443 }).str('site', { max: 80 }).str('tls_fingerprint', { required: true, max: 100 }).str('api_key', { max: 300 }).str('write_key', { max: 300 }).bool('enabled', { def: true }).done();
    if (!DHOST.test(b.host) && !/^\d{1,3}(\.\d{1,3}){3}$/.test(b.host)) throw new HttpError(400, 'host: the FortiGate\'s DDNS name or address (no https://, no path)');
    if (!FP.test(b.tls_fingerprint)) throw new HttpError(400, 'tls_fingerprint: the SHA-256 fingerprint of the FortiGate certificate, AA:BB:… (32 pairs) - required: a DDNS name can be re-pointed');
    if (b.api_key !== undefined && /\s/.test(b.api_key)) throw new HttpError(400, 'api_key: no spaces');
    if (b.write_key !== undefined && /\s/.test(b.write_key)) throw new HttpError(400, 'write_key: no spaces');
    if (b.write_key && (b.write_key === b.api_key || b.write_key === (sec().direct || {})[name])) throw new HttpError(400, 'write_key: use a separate REST API admin for changes, not the read key');
    const paths = cfg._paths || {}; if (!paths.config || !paths.secrets) throw new HttpError(409, 'config / secrets files not available');
    const had = !!((sec().direct || {})[name]); if (!had && !b.api_key) throw new HttpError(400, 'api_key: the FortiGate REST API key (a read-only API administrator)');
    const entry = { name, host: b.host.toLowerCase(), port: b.port, site: b.site || '', tls_fingerprint: b.tls_fingerprint.toUpperCase(), enabled: b.enabled };
    const file = read(paths.config), fm = Object.assign({}, file.fortimanager || {}); fm.direct = (fm.direct || []).filter((x) => x.name !== name).concat(entry); file.fortimanager = fm; writeJson(paths.config, file);
    cfg.fortimanager = Object.assign(cfg.fortimanager || {}, { direct: fm.direct });
    if (b.api_key || b.write_key) { const s2 = read(paths.secrets), m = Object.assign({}, s2.fortimanager || {}); if (b.api_key) m.direct = Object.assign({}, m.direct || {}, { [name]: b.api_key }); if (b.write_key) m.direct_write = Object.assign({}, m.direct_write || {}, { [name]: b.write_key }); s2.fortimanager = m; writeJson(paths.secrets, s2); secretsObj().fortimanager = Object.assign(secretsObj().fortimanager || {}, { direct: m.direct, direct_write: m.direct_write }); }
    audit(ctx, 'netops.fortigate.direct.save', name, { host: entry.host, port: entry.port, enabled: entry.enabled, api_key_changed: !!b.api_key, write_key_changed: !!b.write_key });
    return { devices: dview() };
  }));
  // the certificate a standalone FortiGate presents (a TLS handshake only, nothing sent), to confirm before it is pinned with its API key:
  // a stored FortiGate by name, or the address of one an administrator is adding (a DDNS name or IPv4, a port) - administrators only
  const TP = require('./tls-peek'), dpeek = deps.tlsPeek || TP.peek;
  api.route('POST', `${P}/fortimanager/direct/peek`, wrap(deps, 'admin', async (ctx) => {
    const b = body(ctx.body).str('name', { max: 63 }).str('host', { max: 253 }).int('port', { min: 1, max: 65535 }).done();
    let host = b.host, port = b.port || 443;
    if (b.name) { if (!NAME.test(b.name)) throw new HttpError(400, 'name: the FortiGate name'); const d = ((cfg.fortimanager || {}).direct || []).find((x) => x.name === b.name); if (!d) throw new HttpError(404, 'no standalone FortiGate named ' + b.name); host = d.host; port = b.port || d.port || 443; }
    if (!host || (!DHOST.test(host) && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host))) throw new HttpError(400, 'host: the FortiGate\'s DDNS name or address (no https://, no path)');
    let r; try { r = TP.describe(await dpeek(host, port), host, port); } catch (e) { throw new HttpError(e.status || 502, e.message); }
    const pinned = b.name ? (((cfg.fortimanager || {}).direct || []).find((x) => x.name === b.name) || {}).tls_fingerprint || null : null;
    r.pinned = pinned; r.matches_pinned = pinned ? pinned.toUpperCase() === r.fingerprint256 : null;
    audit(ctx, 'netops.fortigate.direct.peek', b.name || host, { host, port, fingerprint: r.fingerprint256, matches_pinned: r.matches_pinned }); return r;
  }));
  api.route('POST', `${P}/fortimanager/direct/:name/remove`, wrap(deps, 'admin', async (ctx) => {
    body(ctx.body).done(); const name = String(ctx.params.name || ''); if (!NAME.test(name)) throw new HttpError(400, 'name: the FortiGate name');
    const paths = cfg._paths || {}; if (!paths.config || !paths.secrets) throw new HttpError(409, 'config / secrets files not available');
    const file = read(paths.config), fm = Object.assign({}, file.fortimanager || {}); if (!(fm.direct || []).some((x) => x.name === name)) throw new HttpError(404, 'no standalone FortiGate named ' + name);
    fm.direct = fm.direct.filter((x) => x.name !== name); file.fortimanager = fm; writeJson(paths.config, file); cfg.fortimanager = Object.assign(cfg.fortimanager || {}, { direct: fm.direct });
    const s2 = read(paths.secrets), m = Object.assign({}, s2.fortimanager || {}); if (m.direct) { delete m.direct[name]; s2.fortimanager = m; writeJson(paths.secrets, s2); if (secretsObj().fortimanager && secretsObj().fortimanager.direct) delete secretsObj().fortimanager.direct[name]; }
    audit(ctx, 'netops.fortigate.direct.remove', name, {}); return { devices: dview() };
  }));
  // the connection check from the SIEM server, layer by layer (address, DNS, TCP, certificate vs the pin, key, sign-in, ADOMs / FortiGates);
  // the last result is kept in the status the settings show
  api.route('POST', `${P}/fortimanager/check`, wrap(deps, 'admin', async (ctx) => { body(ctx.body).done(); const r = await F.check(); const bad = r.steps.find((x) => x.ok === false);
    audit(ctx, 'netops.fortimanager.check', '', { ok: r.ok, failed: bad ? bad.key : null }); return r; }));
  api.route('POST', `${P}/fortimanager/test`, wrap(deps, 'admin', async (ctx) => { body(ctx.body).done(); const r = await F.testConnection(); audit(ctx, 'netops.fortimanager.test', '', { ok: r.ok }); return r; }));
  api.route('POST', `${P}/fortimanager/poll`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done(); if (!(sec().api_key && (cfg.fortimanager || {}).base_url) && !((cfg.fortimanager || {}).direct || []).length) throw new HttpError(409, 'neither FortiManager nor a standalone FortiGate is connected - an administrator adds them in the Integration Hub');
    const s = await F.poll(); audit(ctx, 'netops.fortimanager.poll', '', { devices: s.devices, error: s.last_error ? 'yes' : 'no' }); return s;
  }));
  // + the HA findings (fgt-ha.js, medium and above) on the same list - Operations Command's FortiGate attention items read it
  api.route('GET', `${P}/fortimanager/fleet`, wrap(deps, null, () => {
    const v = F.fleet(), H = deps.fgtHa;
    if (H && typeof H.attention === 'function') { try { const hf = H.attention(); if (hf.length) { const SV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }; v.findings = hf.concat(v.findings || []).sort((a, b) => (SV[b.severity] || 0) - (SV[a.severity] || 0)).slice(0, 500); } v.ha_findings = hf.length; }
      catch (e) { log.warn('fortimanager fleet: HA findings not added', { err: String(e.message).slice(0, 160) }); /* the fleet answers without them */ } }
    return v;
  }));
  // SSL VPN users connected now, users without a second factor, FortiToken holders: personal data - operators, each read audited
  api.route('GET', `${P}/fortimanager/sslvpn`, wrap(deps, 'operator', (ctx) => { const L = F.sslvpn(); audit(ctx, 'netops.sslvpn.read', '', { devices: L.length, sessions: L.reduce((n, x) => n + (x.sessions || []).length, 0) }); return { devices: L }; }));
  // the SIEM's address as the FortiGate sees it: configured (onboard.siem_ip), else the route's source address (a UDP "connect" sends nothing)
  const srcIp = deps.fgtLocalIp || ((ip) => new Promise((ok) => { let s; const done = (v) => { try { s.close(); } catch (e) { /* never opened: nothing to free */ } ok(v); };
    try { s = require('node:dgram').createSocket('udp4'); s.on('error', () => done(null)); s.connect(9, ip, () => { let a = null; try { a = s.address().address; } catch (e) { a = null; /* no route */ } done(a); }); } catch (e) { ok(null); /* no route from here */ } }));
  api.route('GET', `${P}/fortimanager/setup`, wrap(deps, 'operator', async (ctx) => {
    const ip = String((ctx.query && ctx.query.ip) || '').trim(); if (ip && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) throw new HttpError(400, 'ip: a FortiGate IPv4 address');
    const ob = cfg.onboard || {}, sl = cfg.syslog || {}, nfc = cfg.netflow || {}, st = deps.state ? (deps.state.collection('netflow_cfg').get('settings') || {}) : {};
    let siem = ob.siem_ip || null; if (!siem && ip) siem = await Promise.race([srcIp(ip), new Promise((r) => setTimeout(() => r(null), 1500))]);
    if (!siem && sl.host && !/^(0\.0\.0\.0|127\.0\.0\.1|::)$/.test(sl.host)) siem = sl.host;
    const ports = Object.assign({ netflow: 2055, ipfix: 4739, sflow: 6343 }, nfc.ports || {}, st.ports || {});
    return fortigateCommands({ siemIp: siem, syslogPort: (sl.tcp && sl.tcp.port) || 5514, netflowPort: ports.netflow, sflowPort: ports.sflow, sourceIp: ip || null, fleet: !ip || String((ctx.query && ctx.query.fleet) || '') === '1' });
  }));
  api.route('GET', `${P}/fortimanager/devices/:id`, wrap(deps, null, (ctx) => { const id = String(ctx.params.id || ''); if (!/^[A-Za-z0-9 ._()-]{1,63}$/.test(id)) throw new HttpError(400, 'id: a FortiGate serial or name'); return F.device(id); }));
  api.route('GET', `${P}/fortimanager/changes`, wrap(deps, null, () => ({ changes: F.changes(), types: F.TYPES, write_enabled: F.status().write_enabled })));
  api.route('POST', `${P}/fortimanager/changes`, wrap(deps, 'operator', async (ctx) => {
    const b = body(ctx.body).oneOf('type', Object.keys(F.TYPES), { required: true }).list('devices', { required: true, max: 100, item: 'str', itemMax: 63 }).str('package', { max: 127 }).str('version', { max: 12 }).str('window', { max: 16 }).str('rollback', { max: 400 }).str('reason', { required: true, max: 600 }).int('policyid', { min: 1, max: 1000000 }).str('op', { max: 20 }).str('list', { max: 40 }).str('value', { max: 260 }).str('action', { max: 10 }).done();
    const c = F.propose(b, ctx.user);
    audit(ctx, 'netops.fortimanager.change.propose', c.id, { type: c.type, devices: c.devices.length, adom: c.adom, package: c.package || null, version: c.version || null, policyid: c.policyid || null, op: c.op || null, list: c.list || null, value: c.value || null, action: c.action || null });
    return c;
  }));
  const id = (ctx) => param(String(ctx.params.id || ''), 'id');
  api.route('POST', `${P}/fortimanager/changes/:id/decide`, wrap(deps, 'approve:eng:security', async (ctx) => {
    const b = body(ctx.body).oneOf('decision', ['approved', 'rejected'], { required: true }).str('comment', { max: 400 }).done();
    const c = F.decide(id(ctx), b.decision, ctx.user, b.comment);
    audit(ctx, 'netops.fortimanager.change.' + (b.decision === 'approved' ? 'approve' : 'reject'), c.id, { type: c.type, devices: c.devices.length, proposed_by: c.proposed_by });
    return c;
  }));
  api.route('POST', `${P}/fortimanager/changes/:id/run`, wrap(deps, 'operator', async (ctx) => {
    body(ctx.body).done();
    const c = await F.run(id(ctx), ctx.user);
    audit(ctx, 'netops.fortimanager.change.run', c.id, { type: c.type, devices: c.devices.length, status: c.status, task: c.task == null ? null : c.task });
    if (c.status === 'failed') log.warn('fortimanager: change failed', { id: c.id, err: c.error });
    return c;
  }));
  api.route('POST', `${P}/fortimanager/changes/:id/refresh`, wrap(deps, 'operator', async (ctx) => { body(ctx.body).done(); const before = F.get(id(ctx)); const c = await F.refreshTask(id(ctx)); if (before && before.status !== c.status) audit(ctx, 'netops.fortimanager.change.result', c.id, { status: c.status, task: c.task }); return c; }));
  api.route('POST', `${P}/fortimanager/changes/:id/done`, wrap(deps, 'operator', async (ctx) => {
    const b = body(ctx.body).str('note', { required: true, max: 400 }).done(); const c = F.markDone(id(ctx), ctx.user, b.note);
    audit(ctx, 'netops.fortimanager.change.done', c.id, { type: c.type, devices: c.devices.length });
    return c;
  }));
  return F;
}

module.exports = { register };
