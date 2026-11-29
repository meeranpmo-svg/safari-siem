// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
const tls = require('node:tls');
const net = require('node:net');
const dnsP = require('node:dns').promises;
const { X509Certificate } = require('node:crypto');
const { body, isIp } = require('./check');
const { isHuman } = require('./approve-scopes');
const ldap = require('./discovery/ldap-client');
/*
 * Connect Active Directory ({P} = /api/itam; Integration Hub -> Active Directory -> Connect): the guided way to set the directory
 * connection that Directory users (import), SSO Access from AD, AD Management, access reviews and HR onboarding all use - without
 * typing ldaps:// URLs, a CA file path, a bind DN or a base DN.
 *   discover     the domain name, a domain controller's name or its IP address -> the domain and every domain controller (SRV
 *                _ldap._tcp.dc._msdcs.<domain>), asked of the platform's DNS and then of the domain controller itself; each with its
 *                address and whether LDAPS answers; the /etc/hosts lines when the platform's DNS does not know the domain
 *   certificate  a domain controller -> the certificate it presents on LDAPS (636) and the root CA in its chain, with SHA-256
 *                fingerprints for the administrator to compare (certlm.msc on the DC). READ ONLY: the handshake is not trusted and
 *                nothing is sent over it; trust comes only from the administrator's confirmation, and from then on every connection
 *                verifies the certificate and the DC's name against that CA
 *                A domain controller typed as an IP ADDRESS: its certificate is for its name, not the address - the name is taken from
 *                the certificate (verify_as) and every connection dials the IP and verifies the certificate under that name
 *   test         sign in with user@domain (or DOMAIN\user, or a DN) over verified LDAPS, read the domain from the root DSE, find the
 *                account and count the people - nothing saved. A PRIVILEGED account (adminCount = 1, or Domain / Enterprise Admins,
 *                Administrators, operators ...) is REFUSED: reading people needs only a normal domain user
 *   save         the same test again on the server, then the settings through HR onboarding's directory settings (the password is
 *                sealed in the vault there, never returned, logged or audited)
 *   POST /ad-connect/discover     admin  {domain?, hints[]?} - a domain, DC names and / or IP addresses        audited
 *   POST /ad-connect/certificate  admin  {server, ip?} - ip: dial it for a DC name the platform's DNS cannot resolve audited
 *   POST /ad-connect/test         admin  {servers[] (name | {name, ip}), ca_pem | pins, user, password}       audited
 *   POST /ad-connect/save         admin  {servers[], ca_pem | pins + pin_until, user, password, domain}        audited
 *   STOPGAP pins {dc name: SHA-256 fingerprint}: no usable CA - each DC's own self-signed certificate (2048-bit or more, SHA-256, for its
 *   name) trusted by its fingerprint, compared by the administrator; with an end date of at most three months (pin_until). A CA later
 *   replaces the pins. The certificate read in step 2 says whether it can be pinned (self_signed.pinnable)
 */
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });
const DOMAIN = /^(?=.{3,253}$)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/;
const SERVER = /^(ldaps?:\/\/)?[A-Za-z0-9.-]{1,253}(:\d{1,5})?\/?$/i;
const PIN = /^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/;
const PEM = /^(-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*)+$/;
const ACCOUNT = /^([^\u0000-\u001f@\\]{1,104}@[A-Za-z0-9.-]{1,253}|[A-Za-z0-9-]{1,15}\\[A-Za-z0-9._ -]{1,20}|CN=[^\u0000-\u001f]{1,400})$/i;
const PRIV = /^(domain admins|enterprise admins|schema admins|administrators|account operators|backup operators|server operators|print operators|dnsadmins|group policy creator owners|key admins|enterprise key admins|organization management)$/i;
const BIND_HELP = { '52e': 'the user name or password is wrong', '775': 'the account is locked out', '533': 'the account is disabled', '532': 'the password has expired', '773': 'the password must be changed before first use', '701': 'the account has expired', '530': 'the account may not sign in at this time', '531': 'the account may not sign in from this computer' };

function createAdConnect(app, opts = {}) {
  const OB = () => opts.ad || (app.addons && app.addons.onboarding && app.addons.onboarding.ad) || null;
  const resolver = opts.dns || dnsP;
  const audit = (who, action, target, detail) => { if (app.audit) app.audit({ by: who.user, role: who.role || '', ip: who.ip || '', action, target, detail }); };
  const warn = (key, msg, detail) => { if (app.log && app.log.every) app.log.every('ad-connect:' + key, 600000, 'warn', msg, detail); };
  const person = (who, what) => { if (!isHuman(who.user)) throw httpErr(403, 'a person ' + what + ', not a service or AI identity'); };
  const baseOf = (domain) => domain.toLowerCase().split('.').map((p) => 'DC=' + p).join(',');
  const url = (s) => { const m = /^(ldaps?:\/\/)?([A-Za-z0-9.-]+)(?::(\d+))?/i.exec(String(s).trim()); const sch = m[1] ? m[1].toLowerCase().replace('://', '') : 'ldaps'; return sch + '://' + m[2].toLowerCase() + ':' + (m[3] || (sch === 'ldaps' ? 636 : 389)); };
  const netWhy = (e, host) => {
    const c = e.code || '', m = String(e.message || '');
    if (/EAI_AGAIN|ENOTFOUND|ENODATA|ESERVFAIL/.test(c + m)) return 'the platform server cannot resolve ' + host + ' - its DNS server must be one of your domain controllers (or add the name to /etc/hosts)';
    if (/ECONNRESET|socket disconnected before secure/i.test(c + m)) return host + ' closed the connection at the TLS handshake - the domain controller has no certificate LDAPS can use, speaks only TLS 1.0 / 1.1, or a firewall inspecting TLS cuts it (read the certificate in step 2 for which)';
    if (/ECONNREFUSED/.test(c + m)) return host + ' refused the connection on that port - LDAPS (636) is off: the domain controller needs a certificate (Active Directory Certificate Services enrols one automatically; or import one into the DC\'s Personal store and restart it)';
    if (/ETIMEDOUT|timeout/i.test(c + m)) return 'no answer from ' + host + ' - a firewall between the platform server and the domain controller drops port 636';
    if (/EHOSTUNREACH|ENETUNREACH/.test(c + m)) return 'no route to ' + host + ' from the platform server';
    if (/ERR_TLS_CERT_ALTNAME_INVALID|Hostname\/IP does not match/i.test(c + m)) return 'the certificate is not for the name ' + host + ' - use the domain controller\'s full name as it appears in its certificate';
    if (/CERT|certificate|self.signed|UNABLE_TO_VERIFY/i.test(c + m)) return 'the domain controller\'s certificate was not issued by the CA you confirmed - read the certificate again';
    return m.slice(0, 200);
  };

  // ---- discovery: whatever the administrator knows - the domain name, a domain controller's name or its IP address - leads to the
  // domain and every domain controller in it. The platform's own DNS is tried first; a domain controller's address is then asked
  // directly (AD domain controllers are DNS servers): its PTR name, else the name in the certificate it presents on LDAPS (read only,
  // nothing sent), gives the domain; the SRV records (_ldap._tcp.dc._msdcs.<domain>) give every domain controller, their A records
  // the addresses; each is checked for LDAPS (TCP 636). A domain controller the platform's DNS cannot resolve carries its IP, so the
  // next steps dial the IP and verify the certificate as the name.
  const PORT = opts.ldapsPort || 636;
  const dnsAt = opts.dnsAt || ((ip) => { const r = new dnsP.Resolver({ timeout: 2500, tries: 1 }); r.setServers([ip]); return r; });
  const reach = opts.probe || ((host, port) => new Promise((ok) => { const k = net.connect({ host, port }); const t = setTimeout(() => { k.destroy(); ok('timeout'); }, opts.probeMs || 3000);
    k.once('connect', () => { clearTimeout(t); k.destroy(); ok('open'); });
    k.once('error', (e) => { clearTimeout(t); const c = String(e.code || ''); ok(/ECONNREFUSED/.test(c) ? 'refused' : /ENOTFOUND|EAI_AGAIN/.test(c) ? 'unresolved' : 'unreachable'); }); }));
  // the names in the certificate a host presents on LDAPS - not trusted, nothing sent; only used to learn the DC's name
  const peerNames = opts.peer || ((host) => new Promise((ok) => { const k = tls.connect({ host, port: PORT, rejectUnauthorized: false, minVersion: 'TLSv1.2', ciphers: ldap.CIPHERS });
    const t = setTimeout(() => { k.destroy(); ok([]); }, opts.probeMs || 3000);
    k.once('secureConnect', () => { clearTimeout(t); const c = k.getPeerCertificate(false); k.destroy(); const n = String((c && c.subjectaltname) || '').split(/,\s*/).filter((x) => /^DNS:/.test(x)).map((x) => x.slice(4));
      if (c && c.subject && c.subject.CN) n.push(String(c.subject.CN)); ok(n); });
    k.once('error', () => { clearTimeout(t); ok([]); /* no LDAPS here: reported by the reachability check */ }); }));
  // the port is open but the TLS handshake is cut: either the DC has no certificate LDAPS can use, or it speaks only TLS 1.0 / 1.1.
  // An old-protocol handshake is tried ONLY to tell the two apart (read only, nothing sent; the connection itself always needs TLS 1.2)
  const RESET = /ECONNRESET|EPIPE|socket disconnected before secure|socket hang up|wrong version number|handshake failure|unsupported protocol|no protocols available|protocol version|insufficient security|no shared signature|no suitable signature|no shared cipher|dh key too small/i;
  // what was agreed in a handshake: protocol, cipher, the certificate's key size and signature hash (read from its DER)
  const SIG = [['md5', '06092a864886f70d010104'], ['sha1', '06092a864886f70d010105'], ['sha1', '06072a8648ce3d0401'], ['sha256', '06092a864886f70d01010b'], ['sha256', '06082a8648ce3d040302'], ['sha384', '06092a864886f70d01010c'], ['sha512', '06092a864886f70d01010d']];
  const sigOf = (raw) => { if (!raw) return ''; const h = raw.toString('hex'); let best = ''; let at = Infinity; for (const [n, o] of SIG) { const i = h.lastIndexOf(o); if (i >= 0 && (best === '' || i > at)) { best = n; at = i; } } return best; };
  const hs = (host, servername, port, o) => new Promise((ok) => { let k; try { k = tls.connect(Object.assign({ host, port, servername, rejectUnauthorized: false }, o)); } catch (e) { ok({ state: 'error' }); return; }
    const t = setTimeout(() => { k.destroy(); ok({ state: 'timeout' }); }, opts.probeMs || 4000);
    k.once('secureConnect', () => { clearTimeout(t); const c = k.getPeerCertificate(false) || {}, ci = k.getCipher() || {};
      const ek = (k.getEphemeralKeyInfo && k.getEphemeralKeyInfo()) || {}, d = { protocol: k.getProtocol() || '', cipher: ci.standardName || ci.name || '', bits: c.bits || 0, sig: sigOf(c.raw), cert: !!(c && c.raw), kx: ek.type ? { type: ek.type, size: ek.size || 0 } : null }; k.destroy(); ok({ state: 'ok', detail: d }); });
    k.once('error', (e) => { clearTimeout(t); ok({ state: RESET.test(String(e.code || '') + ' ' + String(e.message || '')) ? 'reset' : 'error' }); }); });
  // one thing changed at a time: TLS 1.2 as the platform connects; TLS 1.2 with older crypto allowed (SHA-1 signature, small key,
  // CBC ciphers); then TLS 1.0 / 1.1. Read only - nothing is sent; the platform itself always connects with TLS 1.2 and its normal settings
  const WEAK = { ciphers: 'ALL:@SECLEVEL=0' };
  const NOSHA1 = 'RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512';
  const tlsProbe = opts.tlsProbe || (async (host, servername, port = PORT) => {
    const a = await hs(host, servername, port, { minVersion: 'TLSv1.2', ciphers: ldap.CIPHERS }); if (a.state !== 'reset') return a;
    const b = await hs(host, servername, port, Object.assign({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }, WEAK));
    if (b.state === 'ok') { // the same, refusing SHA-1 handshake signatures: if that fails, the DC signs the handshake with SHA-1 only
      const n = await hs(host, servername, port, Object.assign({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', sigalgs: NOSHA1 }, WEAK));
      return { state: 'weak', detail: Object.assign(b.detail, { sha1_handshake: n.state !== 'ok' }) }; }
    const c = await hs(host, servername, port, Object.assign({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1' }, WEAK)); if (c.state === 'ok') return { state: 'legacy', detail: c.detail };
    return { state: 'reset' }; });
  const st = (r) => (typeof r === 'string' ? { state: r === 'ok' ? 'ok' : r } : r || { state: 'error' });
  const seen = (d) => (d ? 'it answered with ' + [d.protocol, d.cipher, d.bits ? d.bits + '-bit key' : '', d.sig ? 'certificate signed with ' + d.sig.toUpperCase() : ''].filter(Boolean).join(', ') : '');
  const certWeak = (d) => [d && d.bits && d.bits < 2048 ? 'a ' + d.bits + '-bit key' : '', d && /^(sha1|md5)$/.test(d.sig) ? 'a ' + d.sig.toUpperCase() + ' signature' : ''].filter(Boolean);
  const NEWCERT = (n) => 'Issue ' + n + ' a new certificate - RSA 2048-bit or larger, signed with SHA-256: from your CA a duplicate of the "Kerberos Authentication" template with Minimum key size 2048; the CA must itself sign with SHA-256 (on the CA: certutil -getreg ca\\csp\\CNGHashAlgorithm). Then on ' + n + ': certutil -pulse, and remove the old certificate from certlm.msc -> Personal.';
  const NO_CERT = (n) => ({ code: 'no_cert', text: 'accepts the connection on ' + PORT + ' but closes it at the TLS handshake, whatever TLS version or crypto is offered - the domain controller has no certificate LDAPS can use',
    fix: 'On ' + n + ': certlm.msc -> Personal -> Certificates needs a certificate issued to ' + n + ' with Server Authentication and its private key - from your AD CS the "Domain Controller Authentication" or "Kerberos Authentication" template (auto-enrolment: gpupdate /force then certutil -pulse). Check with certutil -verifystore My; while none is usable the System log shows Schannel event 36886. If a good certificate is there: a firewall doing SSL / deep inspection on TCP ' + PORT + ' also cuts the handshake - exempt it.' });
  // a certificate whose private key is in an old CryptoAPI provider (the version 1 "Domain Controller" template) can sign the TLS 1.2
  // handshake with SHA-1 only - Schannel then offers nothing else
  const SHA1HS = (n) => 'The certificate LDAPS uses on ' + n + ' keeps its private key in an old CryptoAPI provider, which can sign only with SHA-1 - typical of the version 1 "Domain Controller" template. Issue it a certificate whose key is in the "Microsoft Software Key Storage Provider": on the CA duplicate "Kerberos Authentication" (Cryptography tab: Provider Category = Key Storage Provider, RSA 2048, request hash SHA256), issue it, supersede "Domain Controller" with it, then on ' + n + ': certutil -pulse and remove the old one from certlm.msc -> Personal. certutil -store My on ' + n + ' shows "Provider = Microsoft RSA SChannel Cryptographic Provider" (or another CSP) for the old one.';
  // the certificate's own signature is made by the CA: SHA-1 / MD5 there means the CA signs with it, so a new template on that CA still
  // gives a SHA-1 certificate - the CA comes first (a new SHA-256 CA, or until then a pinned self-signed certificate)
  const caWeak = (d) => !!(d && /^(sha1|md5)$/.test(d.sig));
  const CA_FIRST = (n, d, s1) => 'The certificate on ' + n + ' is signed by your CA with ' + d.sig.toUpperCase() + ', so the CA itself signs with ' + d.sig.toUpperCase() + ' - a new template on that CA would still give ' + n + ' a ' + d.sig.toUpperCase() + ' certificate (check on the CA: certutil -getreg ca\\csp\\CNGHashAlgorithm and certutil -ca.cert ca.cer, then certutil -dump ca.cer for its key length and provider). '
    + '1) The CA: a new Enterprise CA whose key is RSA 2048 or larger in a Key Storage Provider and which signs with SHA-256 (an old CA with its key in a CryptoAPI provider cannot be moved to SHA-256 by a registry change); keep the old CA only until its certificates are replaced. '
    + 'Until then: pin a self-signed certificate on ' + n + ' by its fingerprint (step 2 of this wizard). '
    + '2) On the new CA: a duplicate of "Kerberos Authentication" (Cryptography tab: Provider Category = Key Storage Provider, RSA 2048, request hash SHA256) that supersedes "Domain Controller" and "Domain Controller Authentication"; then on ' + n + ': certutil -pulse and remove the old certificate from certlm.msc -> Personal.'
    + (s1 ? ' The SHA-1-only handshake goes away with it: the old key sits in a CryptoAPI provider (certutil -store My on ' + n + ' shows "Provider = Microsoft RSA SChannel Cryptographic Provider" or another CSP), the new one in "Microsoft Software Key Storage Provider".' : '');
  // a DC that answers only with a finite-field Diffie-Hellman key exchange (DHE): the platform does not offer DHE (usually a 1024-bit group)
  const dheOnly = (d) => !!(d && ((d.kx && d.kx.type === 'DH') || (/(^|_|-)DHE(_|-)/.test(d.cipher || '') && !/ECDHE/.test(d.cipher || ''))));
  const DHE_FIX = (n) => 'On ' + n + ' turn on the ECDHE cipher suites (Group Policy -> Computer Configuration -> Administrative Templates -> Network -> SSL Configuration Settings -> SSL Cipher Suite Order: put TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 first; or in PowerShell: Enable-TlsCipherSuite -Name TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 -Position 0), and raise the Diffie-Hellman group to 2048 bits (HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\KeyExchangeAlgorithms\\Diffie-Hellman: ServerMinKeyBitLength = 0x800 (DWORD)). Restart ' + n + ' in a maintenance window, then press Try again. Check a hardening tool or GPO did not remove the ECDHE suites.';
  const WEAK_TLS = (n, d) => { const cw = certWeak(d), s1 = !!(d && d.sha1_handshake), oldCipher = !s1 && !cw.length && d && d.cipher && !/GCM|CHACHA/i.test(d.cipher);
    if (!s1 && !cw.length && dheOnly(d)) return { code: 'dhe_only', detail: d, text: 'TLS 1.2 works only with a Diffie-Hellman (DHE) key exchange' + (d.kx && d.kx.size ? ' using a ' + d.kx.size + '-bit group' : '') + ' - the platform accepts ECDHE (or RSA) with AES-GCM; ' + n + ' offers neither - ' + seen(d), fix: DHE_FIX(n) };
    return { code: 'weak_tls', detail: d || null, text: 'TLS 1.2 works, but only with crypto below the platform\'s minimum' + (s1 ? ': the domain controller signs the TLS handshake with SHA-1 only' : '') + (cw.length ? (s1 ? '; ' : ': ') + 'the certificate has ' + cw.join(' and ') : '') + (oldCipher ? ': only old cipher suites (' + d.cipher + ')' : '') + ' - ' + seen(d),
      fix: (caWeak(d) ? CA_FIRST(n, d, s1) + ' ' : s1 ? SHA1HS(n) + ' ' : cw.length ? NEWCERT(n) + ' ' : '') + (oldCipher ? 'Turn on the TLS 1.2 ECDHE AES-GCM cipher suites on ' + n + ': Group Policy -> Computer Configuration -> Administrative Templates -> Network -> SSL Configuration Settings -> SSL Cipher Suite Order (put TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 first); Windows Server 2012 R2 needs update KB2919355 for them.' : '') || NEWCERT(n) }; };
  const OLD_TLS = (n, d) => { const cw = certWeak(d);
    return { code: 'old_tls', detail: d || null, text: 'speaks only ' + ((d && d.protocol) || 'TLS 1.0 / 1.1') + ' on LDAPS - the platform requires TLS 1.2 - ' + seen(d),
      fix: 'Enable TLS 1.2 for Schannel on ' + n + ' (HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Server: Enabled = 1, DisabledByDefault = 0) and restart it in a maintenance window. Windows Server 2008 R2 has it off by default; 2012 and later have it on unless a hardening policy turned it off.' + (cw.length ? ' The certificate also has ' + cw.join(' and ') + ': ' + NEWCERT(n) : '') }; };
  const diagOf = (r, n) => { const x = st(r); return x.state === 'reset' ? NO_CERT(n) : x.state === 'weak' ? WEAK_TLS(n, x.detail) : x.state === 'legacy' ? OLD_TLS(n, x.detail) : null; };
  const FQDN = /^(?=.{3,253}$)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/;
  const isName = (x) => FQDN.test(x) && !isIp(x) && !/^\d+(\.\d+)+$/.test(x);
  const domOf = (fqdn) => { const p = String(fqdn || '').toLowerCase().replace(/\.$/, '').split('.'); return p.length >= 3 ? p.slice(1).join('.') : ''; };
  const short = (e) => String((e && (e.code || e.message)) || 'no answer').slice(0, 60);
  async function srvAt(R, domain) { const r = await R.resolveSrv('_ldap._tcp.dc._msdcs.' + domain); return r.sort((a, c) => a.priority - c.priority || c.weight - a.weight).map((x) => String(x.name).replace(/\.$/, '').toLowerCase()).filter((x, i, a) => a.indexOf(x) === i).slice(0, 8); }

  // what the four ports say about a domain controller that does not answer on LDAPS - the reason, and what to do
  const RULE = '"Active Directory Domain Controller - Secure LDAP (TCP-In)"';
  function diagnose(x, h) {
    const P = x.ports, up = (p) => P[p] === 'open', all = (st) => [636, 389, 88, 53].every((p) => P[p] === st);
    if (P[636] === 'refused') return { code: 'ldaps_off', text: 'the server is up but refuses port 636 - LDAPS is not running: the domain controller has no certificate for it', fix: 'Give the domain controller a certificate (Active Directory Certificate Services enrols one automatically; or import one with Server Authentication into its Personal store) - LDAPS starts on its own within minutes.' };
    if (up(389)) return { code: 'only_636_blocked', text: 'answers on LDAP (389) but port 636 is dropped - a firewall blocks only Secure LDAP', fix: 'On ' + h + ' (PowerShell as administrator): Enable-NetFirewallRule -DisplayName ' + RULE + '. Check Get-NetConnectionProfile shows DomainAuthenticated. A firewall between the platform server and ' + h + ' must allow TCP 636.' };
    if (up(88) || up(53)) return { code: 'ldap_blocked', text: 'answers on ' + [up(88) ? 'Kerberos (88)' : '', up(53) ? 'DNS (53)' : ''].filter(Boolean).join(' and ') + ' but not on LDAP (389, 636) - a firewall drops LDAP, or this is a DNS server and not a domain controller', fix: 'On ' + h + ': Get-ADDomainController -Identity $env:COMPUTERNAME - if it fails, it is not a domain controller: leave it out. If it is one, enable the firewall rules ' + RULE + ' and "Active Directory Domain Controller - LDAP (TCP-In)".' };
    if (P[389] === 'refused' && P[88] === 'refused') return { code: 'not_dc', text: 'the server is up but refuses LDAP and Kerberos - it is not a domain controller', fix: 'Leave ' + h + ' out, or check the address: a domain controller always answers on 88 and 389.' };
    if (all('unreachable') || P[636] === 'unreachable') return { code: 'no_route', text: 'no route from the platform server to ' + h, fix: 'Check the address, and the routing / VLAN between the platform server and ' + h + '.' };
    if (all('unresolved')) return { code: 'unresolved', text: 'the platform server cannot resolve ' + h, fix: 'Type the domain controller\'s IP address instead of its name.' };
    return { code: 'silent', text: 'nothing answers on 53, 88, 389 or 636 - the server is off, the address is wrong, or a firewall drops everything from the platform server', fix: 'From the platform server: ping ' + h + '. If it answers, the Windows Firewall on ' + h + ' (or a firewall between) drops the domain controller ports - allow TCP 53, 88, 389 and 636 from the platform server.' };
  }

  async function discover(b0, who) {
    person(who, 'discovers the domain');
    const b = body(b0 || {}).str('domain', { max: 253 }).list('hints', { max: 8, item: 'str', itemMax: 253 }).done();
    const given = [b.domain || ''].concat(b.hints || []).map((x) => x.trim().toLowerCase().replace(/^ldaps?:\/\//, '').replace(/:\d+\/?$/, '').replace(/\.$/, '')).filter(Boolean);
    if (!given.length) throw httpErr(400, 'domain: type the domain name (corp.local), a domain controller\'s name or its IP address');
    const bad = given.filter((x) => !isIp(x) && !isName(x)); if (bad.length) throw httpErr(400, 'domain: ' + bad[0].slice(0, 80) + ' is not a domain name, a domain controller name or an IP address');
    const steps = [], step = (ok, text) => steps.push({ ok, text: String(text).slice(0, 300) });
    const ips = given.filter(isIp), names = given.filter(isName);
    // a typed name is the domain (corp.local) or a domain controller (dc01.corp.local): both are tried as the domain, the DC's parent too
    const cands = []; const cand = (d, from) => { d = String(d || '').toLowerCase(); if (d && FQDN.test(d) && !cands.some((c) => c.d === d)) cands.push({ d, from }); };
    names.forEach((n) => { cand(n, 'typed'); cand(domOf(n), 'the domain of ' + n); });
    const dcName = {};   // ip -> the DC's name learnt from it
    for (const ip of ips.slice(0, 4)) {
      let n = '';
      for (const [R, via] of [[resolver, 'the platform\'s DNS'], [dnsAt(ip), ip]]) { if (n || typeof R.reverse !== 'function') continue; try { n = ((await R.reverse(ip)) || []).map((x) => String(x).toLowerCase()).find((x) => domOf(x)) || ''; if (n) step(true, ip + ' is ' + n + ' (reverse DNS at ' + via + ')'); } catch (e) { /* no PTR record there: the certificate is tried next */ } }
      if (!n) { const pn = (await peerNames(ip)).map((x) => String(x).toLowerCase()).filter((x) => !/^\*/.test(x) && domOf(x)); n = pn[0] || ''; step(!!n, n ? ip + ' is ' + n + ' (the name in its LDAPS certificate)' : ip + ': no reverse DNS name and no certificate on LDAPS (636) naming it'); }
      if (n) { dcName[ip] = n; cand(domOf(n), 'the domain of ' + n); }
    }
    // the SRV records: the platform's DNS first, then each domain controller's address as the DNS server
    let domain = '', found = [], via = null, platformDns = false;
    const servers = ips.slice(0, 4);
    for (const c of cands) {
      try { found = await srvAt(resolver, c.d); domain = c.d; via = null; platformDns = true; step(true, 'the platform\'s DNS lists ' + found.length + ' domain controller(s) for ' + c.d); break; }
      catch (e) { step(false, 'the platform\'s DNS has no domain controller records for ' + c.d + ' (' + short(e) + ')'); }
      for (const ip of servers) { try { found = await srvAt(dnsAt(ip), c.d); domain = c.d; via = ip; step(true, ip + ' (as DNS server) lists ' + found.length + ' domain controller(s) for ' + c.d); break; } catch (e) { step(false, ip + ' (as DNS server) has no records for ' + c.d + ' (' + short(e) + ')'); } }
      if (domain) break;
    }
    // each domain controller: its address (needed when the platform's DNS cannot resolve it) and whether LDAPS answers
    const out = [];
    for (const h of found) {
      let ip = Object.keys(dcName).find((k) => dcName[k] === h) || '', resolvable = false;
      try { const a = await (resolver.resolve4 ? resolver.resolve4(h) : Promise.reject(new Error('no resolve4'))); resolvable = !!(a && a.length); if (!ip && resolvable) ip = a[0]; } catch (e) { /* the platform cannot resolve it: the DC's own DNS is asked below */ }
      if (!resolvable && !ip && via) { try { ip = ((await dnsAt(via).resolve4(h)) || [])[0] || ''; } catch (e) { /* no A record at the DC either: shown without an address */ } }
      out.push({ host: h, url: 'ldaps://' + h + ':' + PORT, ip: resolvable ? '' : ip, address: ip, resolvable, ldaps: await reach(resolvable ? h : ip || h, PORT) });
    }
    // no records anywhere, but addresses were typed: the addresses themselves, named from their certificate
    if (!out.length) for (const ip of servers) out.push({ host: dcName[ip] || ip, url: 'ldaps://' + (dcName[ip] || ip) + ':' + PORT, ip: dcName[ip] ? ip : '', address: ip, resolvable: false, ldaps: await reach(ip, PORT), typed: true });
    // port 636 open is not yet LDAPS: the handshake is tried (no certificate / old TLS cut it)
    await Promise.all(out.filter((x) => x.ldaps === 'open').map(async (x) => { const h = x.resolvable ? x.host : x.address || x.host, r = await tlsProbe(h, isName(x.host) ? x.host : undefined), dg = diagOf(r, isName(x.host) ? x.host : h);
      if (dg) { x.ldaps = { no_cert: 'tls_reset', weak_tls: 'weak_tls', dhe_only: 'dhe_only', old_tls: 'old_tls' }[dg.code]; x.ports = { 636: x.ldaps }; x.diag = dg; step(false, h + ': ' + dg.text); } }));
    // a domain controller that does not answer on LDAPS: LDAP (389), Kerberos (88) and DNS (53) are tried too, to say WHY
    await Promise.all(out.filter((x) => x.ldaps !== 'open' && !x.diag).map(async (x) => { const h = x.resolvable ? x.host : x.address || x.host;
      const [l, k, d] = await Promise.all([reach(h, 389), reach(h, 88), reach(h, 53)]); x.ports = { 636: x.ldaps, 389: l, 88: k, 53: d }; x.diag = diagnose(x, h); step(false, h + ': ' + x.diag.text); }));
    out.sort((a, c) => (a.ldaps === 'open' ? 0 : 1) - (c.ldaps === 'open' ? 0 : 1));
    const open = out.filter((x) => x.ldaps === 'open').length;
    if (out.length) step(open > 0, open + ' of ' + out.length + ' domain controller(s) answer on LDAPS (' + PORT + ')');
    const hosts = !platformDns && out.some((x) => x.ip) ? out.filter((x) => x.ip && isName(x.host)).map((x) => x.ip + ' ' + x.host + ' ' + x.host.split('.')[0]) : [];
    let why = '';
    if (!domain && !out.length) why = (names.length ? 'no domain controller records for ' + cands.map((c) => c.d).join(', ') + ' in the platform\'s DNS' : 'the platform could not learn the domain') + ' - type a domain controller\'s IP address too: the platform asks it directly';
    else if (!domain) why = 'the domain controller records were not found, so only the address(es) you typed are offered' + (out.some((x) => !dcName[x.address]) ? ' - an address with no name: type the domain controller\'s full name' : '');
    else if (!open) why = 'no domain controller answers on LDAPS (' + PORT + '): the domain controllers need a certificate (Active Directory Certificate Services enrols one automatically), and a firewall between the platform server and them must allow TCP ' + PORT;
    const fix = hosts.length ? { text: 'The platform server\'s DNS does not know your domain. Best: point it at a domain controller (' + (via || servers[0]) + ') as its DNS server. Or add these lines to /etc/hosts:', hosts } : null;
    audit(who, 'ad_connect.discover', domain || given[0], { found: out.length, ldaps_open: open, via: via ? 'dc-dns' : platformDns ? 'platform-dns' : 'typed' });
    if (!domain && !out.length) warn('dns', 'AD discovery: no domain controller found', { given: given.length });
    return { domain, base_dn: domain ? baseOf(domain) : '', servers: out, steps, fix, via_dc: via || '', why };
  }

  function info(c) {
    const x = c.raw ? new X509Certificate(c.raw) : null;
    // a certificate may carry no subject (only a DNS name in the SAN, as some self-signed DC certificates do): '' - the names come from the SAN
    return { subject: x ? String(x.subject || '').replace(/\n/g, ', ') : '', issuer: x ? String(x.issuer || '').replace(/\n/g, ', ') : '', valid_from: x ? new Date(x.validFrom).toISOString() : null, valid_to: x ? new Date(x.validTo).toISOString() : null,
      fingerprint256: x ? x.fingerprint256 : '', names: x && x.subjectAltName ? x.subjectAltName.split(/,\s*/).map((n) => n.replace(/^DNS:/, '')).slice(0, 12) : [], ca: x ? !!x.ca : false };
  }
  async function certificate(b0, who) {
    person(who, 'reads the domain controller certificate');
    const b = body(b0 || {}).str('server', { required: true, max: 270, re: SERVER, msg: 'server must be a domain controller name or IP address, e.g. dc01.corp.local or 192.168.1.10' })
      .str('ip', { max: 45, ip: true }).done();
    const u = url(b.server), m = /^ldaps?:\/\/([^:]+):(\d+)$/.exec(u), named = m[1], port = m[2] === '389' ? 636 : Number(m[2]);
    if (b.ip && isIp(named)) throw httpErr(400, 'ip is for a domain controller NAME the platform cannot resolve - the server is already an address');
    const host = b.ip || named;   // dialled
    const got = await new Promise((resolve, reject) => {
      // read the presented chain only: not trusted, nothing sent - the administrator compares the fingerprint
      const s = tls.connect({ host, port, servername: isIp(named) ? undefined : named, rejectUnauthorized: false, minVersion: 'TLSv1.2', ciphers: ldap.CIPHERS });
      const t = setTimeout(() => { s.destroy(); reject(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })); }, opts.timeoutMs || 8000);
      s.once('secureConnect', () => { clearTimeout(t); const p = s.getPeerCertificate(true); s.destroy(); resolve(p); });
      s.once('error', (e) => { clearTimeout(t); reject(e); });
    }).catch(async (e) => { warn('cert', 'AD connect: certificate not read', { host, err: String(e.code || e.message).slice(0, 80) });
      if (RESET.test(String(e.code || '') + ' ' + String(e.message || ''))) { const d = diagOf(await tlsProbe(host, isIp(named) ? undefined : named, port), named);
        if (d) { warn('cert-tls', 'AD connect: LDAPS handshake refused', { host, diag: d.code }); throw Object.assign(httpErr(424, d.text + '. ' + d.fix), { diag: d.code }); } }
      const dnsFail = /EAI_AGAIN|ENOTFOUND|ENODATA|ESERVFAIL/.test(String(e.code || '') + String(e.message || '')) && !isIp(host);
      throw Object.assign(httpErr(424, netWhy(e, host) + (dnsFail ? ' - or give its IP address: the platform connects to the IP and still verifies the certificate as ' + named : '')), dnsFail ? { need_ip: named } : {}); });
    if (!got || !got.raw) throw httpErr(424, host + ' presented no certificate');
    const chain = []; let c = got;
    for (let i = 0; c && c.raw && i < 6; i++) { chain.push(c); if (!c.issuerCertificate || c.issuerCertificate === c || c.issuerCertificate.raw.equals(c.raw)) break; c = c.issuerCertificate; }
    const leaf = info(chain[0]), top = chain[chain.length - 1], topX = new X509Certificate(top.raw);
    const selfSigned = topX.ca && topX.checkIssued(topX);
    // typed as an IP address: the certificate names the DC - verify under that name and dial the IP
    const byIp = isIp(named), dnsNames = leaf.names.filter((n) => /^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(n) && !/^\*/.test(n));
    const cnName = (/(?:^|,\s*)CN=([A-Za-z0-9.-]+)/.exec(leaf.subject) || [])[1] || '';
    const verifyAs = byIp ? (dnsNames[0] || (/\./.test(cnName) ? cnName : '')).toLowerCase() : named;
    let nameOk = true; try { nameOk = !!verifyAs && !tls.checkServerIdentity(verifyAs, chain[0]); } catch (e) { nameOk = false; /* no usable name: reported below */ }
    const root = chain.length > 1 && selfSigned ? Object.assign(info(top), { pem: topX.toString() }) : null;
    // the DC's own self-signed certificate (no CA): it can be PINNED by its fingerprint as a stopgap - only a strong one, for this name, in date
    const leafX = new X509Certificate(chain[0].raw), selfLeaf = chain.length === 1 && !leafX.ca && leafX.subject === leafX.issuer && leafX.verify(leafX.publicKey);   // not checkIssued: a server certificate has no keyCertSign
    let self = null;
    if (selfLeaf) {
      const bits = chain[0].bits || 0, sig = sigOf(chain[0].raw), now = Date.now(), inDate = Date.parse(leafX.validFrom) <= now && now <= Date.parse(leafX.validTo);
      const no = [bits < 2048 ? 'a ' + bits + '-bit key (2048 or more needed)' : '', /^(sha1|md5)$/.test(sig) ? 'a ' + sig.toUpperCase() + ' signature (SHA-256 needed)' : '', !nameOk ? 'not issued to ' + (verifyAs || named) : '', !inDate ? 'outside its dates' : ''].filter(Boolean);
      self = { fingerprint256: leafX.fingerprint256, plain: leafX.fingerprint256.replace(/:/g, '').toLowerCase(), valid_to: new Date(leafX.validTo).toISOString(), bits, sig, pinnable: !no.length, why_not: no.length ? 'cannot be pinned: ' + no.join(', ') : '',
        how_to_check: 'On ' + (verifyAs || named) + ', for the certificate you made for LDAPS: certutil -hashfile C:\\Temp\\ldaps.cer SHA256 (or, in PowerShell: (Get-ChildItem Cert:\\LocalMachine\\My\\<thumbprint>).GetCertHashString("SHA256")) - it must equal the fingerprint above.' };
    }
    audit(who, 'ad_connect.certificate', host, { leaf: leaf.fingerprint256, root: root ? root.fingerprint256 : null, self_signed: !!self });
    return { server: 'ldaps://' + named + ':' + port, host: named, presented: leaf, name_matches: nameOk, verify_as: verifyAs, ip: byIp ? named : (b.ip || ''),
      self_signed: self, by_ip: byIp ? (verifyAs ? 'You typed an IP address. The certificate is for ' + verifyAs + ': the platform connects to ' + host + ' and verifies the certificate under that name.' : 'You typed an IP address and the certificate names no domain controller - type the domain controller\'s full name instead.') : '', chain: chain.map((x) => info(x).subject), root,
      why: root ? '' : self ? 'the domain controller presents its own self-signed certificate - no CA. As a stopgap until your CA is fixed, pin it by its fingerprint (below)' : 'the domain controller did not send its root CA - export it (on the DC: certlm.msc -> Trusted Root Certification Authorities -> your CA -> Export, Base-64) and paste it',
      how_to_check: 'On the domain controller: certlm.msc -> Trusted Root Certification Authorities -> the CA -> Details -> Thumbprint (SHA-1 there; PowerShell: (Get-ChildItem Cert:\\LocalMachine\\Root | ? Subject -like "*<CA name>*").GetCertHashString("SHA256")).' };
  }

  // sign in over verified LDAPS, read the domain, find the account, count people - nothing saved
  async function probe(b0) {
    const b = body(b0 || {}).list('servers', { required: true, max: 4 })
      .str('ca_pem', { max: 20000, re: PEM, msg: 'ca_pem must be the root CA certificate (PEM) - read it in step 2 or paste it' })
      .str('pin_until', { max: 10 })
      .str('user', { required: true, max: 420, re: ACCOUNT, msg: 'user must be user@domain, DOMAIN\\user or a DN' }).str('password', { required: true, max: 256 }).str('domain', { max: 253, re: DOMAIN, msg: 'domain must be the AD domain name' }).done();
    // each server: a DC name (or ldaps:// URL), or {name, ip} - dial the IP, verify the certificate as the name
    const targets = b.servers.map((x) => {
      if (typeof x === 'string') { if (!SERVER.test(x)) throw httpErr(400, 'servers: ' + x.slice(0, 80) + ' is not a domain controller name'); if (isIp(x.replace(/^ldaps?:\/\/|:\d+\/?$/gi, ''))) throw httpErr(400, 'servers: ' + x + ' is an IP address - give {name, ip} with the name from its certificate (step 2 does this)'); return { url: url(x) }; }
      if (!x || typeof x !== 'object' || Array.isArray(x)) throw httpErr(400, 'servers: each must be a domain controller name or {name, ip}');
      const n = String(x.name || ''), ip = String(x.ip || '');
      if (!/^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/.test(n) || isIp(n)) throw httpErr(400, 'servers: name must be the domain controller\'s full name from its certificate');
      if (ip && !isIp(ip)) throw httpErr(400, 'servers: ip ' + ip.slice(0, 40) + ' is not an IP address');
      const port = x.port === undefined ? 636 : Number(x.port); if (!Number.isInteger(port) || port < 1 || port > 65535) throw httpErr(400, 'servers: port must be 1-65535 (636 for LDAPS)');
      const u = 'ldaps://' + n.toLowerCase() + ':' + port;
      return ip ? { url: u, ip } : { url: u };
    });
    // trust: the root CA (ca_pem), OR - stopgap - each DC's own certificate pinned by its SHA-256 fingerprint (pins {dc name: fingerprint})
    const P = b0 && b0.pins;
    if (!b.ca_pem === (P === undefined)) throw httpErr(400, P === undefined ? 'ca_pem is required - read it in step 2 or paste it (or pin each domain controller\'s certificate)' : 'give ca_pem or pins, not both');
    let pins = null;
    if (P !== undefined) {
      if (!P || typeof P !== 'object' || Array.isArray(P) || Object.keys(P).length > 4) throw httpErr(400, 'pins must be {domain controller name: SHA-256 fingerprint}');
      pins = {}; for (const [k, v] of Object.entries(P)) { if (!/^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/.test(k) || !PIN.test(String(v))) throw httpErr(400, 'pins: ' + String(k).slice(0, 60) + ' must be a domain controller name with its SHA-256 fingerprint (AA:BB:...)'); pins[k.toLowerCase()] = String(v).toUpperCase(); }
      for (const t of targets) { const h = t.url.replace(/^ldaps?:\/\/|:\d+$/g, ''); if (!pins[h]) throw httpErr(400, 'pins: no fingerprint for ' + h + ' - every domain controller is pinned, or the CA is used'); t.pin = pins[h]; }
      if (Object.keys(pins).some((h) => !targets.some((t) => t.url.replace(/^ldaps?:\/\/|:\d+$/g, '') === h))) throw httpErr(400, 'pins: a fingerprint for a domain controller not in servers');
    } else { try { const x = new X509Certificate(b.ca_pem); if (!x.ca) throw httpErr(400, 'ca_pem is not a CA certificate - give the root CA, not the domain controller\'s own certificate (or pin it as a stopgap)'); } catch (e) { if (e.status) throw e; throw httpErr(400, 'ca_pem is not a readable certificate'); } }
    const servers = targets.map((t) => t.url), L = opts.ldap || ldap;
    const client = L.createClient({ servers: targets, ca: b.ca_pem || undefined, timeoutMs: opts.timeoutMs || 10000 });
    let r;
    try {
      r = await client.run(async (conn) => {
        await conn.bind(b.user, b.password);
        const root = (await conn.search('', { scope: 'base', filter: '(objectClass=*)', attributes: ['defaultNamingContext', 'dnsHostName', 'domainFunctionality'] })).entries[0];
        const ra = (k) => ((root && root.attrs[k.toLowerCase()]) || [])[0] || '';
        const base = ra('defaultNamingContext'); if (!base) throw httpErr(424, 'the directory did not say its domain (no defaultNamingContext in the root DSE) - is this an Active Directory domain controller?');
        const esc = L.escapeFilter, u = b.user;
        const f = /^CN=/i.test(u) ? null : /@/.test(u) ? '(userPrincipalName=' + esc(u) + ')' : '(sAMAccountName=' + esc(u.split('\\')[1]) + ')';
        const acc = f ? (await conn.search(base, { filter: '(&(objectClass=user)' + f + ')', attributes: ['distinguishedName', 'adminCount', 'memberOf', 'userPrincipalName'], sizeLimit: 2 })).entries[0]
          : (await conn.search(u, { scope: 'base', filter: '(objectClass=*)', attributes: ['distinguishedName', 'adminCount', 'memberOf', 'userPrincipalName'] }).catch(() => ({ entries: [] /* a DN that does not exist: reported as not found below */ }))).entries[0];
        const people = await conn.search(base, { filter: '(&(objectCategory=person)(objectClass=user))', attributes: ['userAccountControl'], pageSize: 1000, maxEntries: 50000 });
        const enabled = people.entries.filter((e) => !((parseInt((e.attrs.useraccountcontrol || [])[0], 10) || 0) & 2)).length;
        return { base, dc: ra('dnsHostName'), server: conn.server && conn.server.url, acc, people: people.entries.length, enabled, capped: people.entries.length >= 50000 };
      });
    } catch (e) {
      if (e.status) throw e;
      const ad = /\bdata ([0-9a-f]{3})\b/i.exec(String(e.diagnostic || e.message || ''));
      if (ad && BIND_HELP[ad[1]]) throw httpErr(401, 'the domain controller refused the sign-in: ' + BIND_HELP[ad[1]] + ' (AD code ' + ad[1] + ')');
      if (e.code === 'EMPTY_PASSWORD') throw httpErr(400, 'password is required');
      if (/PIN_MISMATCH|PIN_EXPIRED|not the pinned one|pinned certificate is outside/.test(String(e.message || '') + ' ' + String(e.code || ''))) throw httpErr(424, 'the domain controller\'s certificate is not the one you pinned (or is out of date) - read the certificate again in step 2');
      const host = (targets[0].ip || servers[0] || '').replace(/^ldaps?:\/\/|:\d+$/g, '');
      const why = String(e.message || '').split(' — ').pop();
      warn('test', 'AD connect: sign-in test failed', { err: String(e.code || '').slice(0, 40) });
      throw httpErr(424, 'no domain controller answered: ' + netWhy({ code: e.code, message: why }, host));
    }
    if (!r.acc) throw httpErr(424, 'signed in, but the account ' + b.user + ' was not found under ' + r.base + ' - use the account\'s user@domain name');
    const groups = (r.acc.attrs.memberof || []).map((g) => (/^CN=((?:[^,\\]|\\.)+)/i.exec(g) || [])[1] || g);
    const priv = groups.filter((g) => PRIV.test(g));
    if ((r.acc.attrs.admincount || [])[0] === '1' || priv.length) throw httpErr(403, 'refused: ' + b.user + ' is a privileged account (' + (priv.length ? priv.join(', ') : 'adminCount = 1') + '). Reading people needs only a normal domain user - create a dedicated service account (step 3) and use that');
    const ips = {}; for (const t of targets) if (t.ip) ips[t.url.replace(/^ldaps?:\/\/|:\d+$/g, '')] = t.ip;
    return { b, pins, servers, ips, base_dn: r.base, bind_dn: r.acc.dn, dc: r.dc, server: r.server, people: r.people, enabled: r.enabled, capped: r.capped, domain: b.domain || r.base.replace(/DC=/gi, '').split(',').join('.').toLowerCase() };
  }
  const pub = (r) => ({ ok: true, server: r.server, dc: r.dc, base_dn: r.base_dn, bind_dn: r.bind_dn, people: r.people, enabled: r.enabled, capped: r.capped, domain: r.domain });
  async function test(b0, who) {
    person(who, 'tests the directory sign-in');
    let r; try { r = await probe(b0); } catch (e) { audit(who, 'ad_connect.test', 'directory', { ok: false, error: String(e.message).slice(0, 200) }); throw e; }
    audit(who, 'ad_connect.test', r.base_dn, { ok: true, server: r.server, people: r.people });
    return pub(r);
  }
  async function save(b0, who) {
    person(who, 'connects the directory');
    const ob = OB(); if (!ob) throw httpErr(409, 'HR onboarding (which holds the directory connection) is not installed - run the update');
    const r = await probe(b0);
    if (r.pins) { const u = Date.parse(String(r.b.pin_until || '') + 'T23:59:59Z'); if (!/^\d{4}-\d{2}-\d{2}$/.test(String(r.b.pin_until || '')) || !(u > Date.now())) throw httpErr(400, 'pin_until: the date the stopgap pin ends (YYYY-MM-DD, at most three months) is required'); }
    ob.configure(Object.assign({ servers: r.servers, server_ips: r.ips }, r.pins ? { server_pins: r.pins, pin_until: r.b.pin_until } : { ca_pem: r.b.ca_pem }, { bind_dn: r.bind_dn, bind_password: r.b.password, base_dn: r.base_dn, upn_suffix: r.domain }), who);
    audit(who, 'ad_connect.save', r.base_dn, Object.assign({ servers: r.servers.length, bind_dn: r.bind_dn, people: r.people }, r.pins ? { trust: 'pinned (stopgap) until ' + r.b.pin_until, pins: r.pins } : { trust: 'ca' }));
    return Object.assign(pub(r), { saved: true });
  }
  return { discover, certificate, test, save };
}

function registerAdConnect(srv, app, X) {
  srv.route('POST', '/ad-connect/discover', (ctx) => { ctx.need('admin'); return X.discover(ctx.body, ctx.who); }, { maxBody: 2048 });
  srv.route('POST', '/ad-connect/certificate', (ctx) => { ctx.need('admin'); return X.certificate(ctx.body, ctx.who); }, { maxBody: 2048 });
  srv.route('POST', '/ad-connect/test', (ctx) => { ctx.need('admin'); return X.test(ctx.body, ctx.who); }, { maxBody: 32768 });
  srv.route('POST', '/ad-connect/save', (ctx) => { ctx.need('admin'); return X.save(ctx.body, ctx.who); }, { maxBody: 32768 });
}
module.exports = { createAdConnect, registerAdConnect };
