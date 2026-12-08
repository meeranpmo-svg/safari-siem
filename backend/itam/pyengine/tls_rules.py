# Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
"""TLS checks - the grade of every certificate endpoint (engine/cert-tls.js reads, this module decides, Node.js commits).
It reads only what it is given and writes nothing.

  tls.grade {endpoints, scans, policy, fleet, now} -> one row per endpoint: grade A / B / C / F with named reasons, the
                                                      protocol / cipher / group matrix, what was not tested, the fix for the
                                                      device kind; counts; the fleet-side settings with their source

Target baseline: TLS 1.3 preferred; TLS 1.2 allowed with ECDHE + AEAD only; no SSL 3.0, TLS 1.0 or 1.1; no RC4, 3DES, NULL,
EXPORT or static RSA key exchange; RSA >= 2048 or EC >= P-256; SHA-256+ signatures; HSTS on public HTTPS (and internal when
the policy says so). Each reason caps the grade (F < C < B < A); the grade is the lowest cap of the reasons not excluded by
the policy. Something NOT TESTED (this server's OpenSSL cannot offer it, or the probe did not answer) never counts as passed
or as disabled: it is listed under not_tested and the grade says it is incomplete. Standard library only.
"""

RANK = {'A': 4, 'B': 3, 'C': 2, 'F': 1}
TARGET_NAMES = {'linux-nginx': 'nginx (Linux)', 'linux-apache': 'Apache (Linux)', 'iis': 'IIS (Windows)', 'exchange': 'Exchange', 'f5': 'F5 BIG-IP',
                'fortigate': 'FortiGate', 'paloalto': 'Palo Alto', 'h3c': 'H3C Comware switch / router', 'h3c-wx': 'H3C WX wireless controller',
                'other': 'Other / by hand', 'none': 'Not set'}
PROTO = [('ssl3', 'SSL 3.0'), ('tls10', 'TLS 1.0'), ('tls11', 'TLS 1.1'), ('tls12', 'TLS 1.2'), ('tls13', 'TLS 1.3')]
SUITE = [('ecdhe_aead', 'ECDHE + AEAD'), ('ecdhe_cbc', 'ECDHE + CBC'), ('dhe', 'DHE'), ('static_rsa', 'Static RSA'), ('3des', '3DES'), ('rc4', 'RC4'),
         ('null', 'NULL'), ('export', 'EXPORT')]
GROUP = [('x25519', 'X25519'), ('p256', 'P-256'), ('p384', 'P-384'), ('x25519mlkem768', 'X25519MLKEM768 (hybrid PQ)'), ('p256mlkem768', 'SecP256r1MLKEM768 (hybrid PQ)')]
HSTS_MIN = 15552000   # 180 days

# code -> (cap, severity, title)
RULES = {
    'ssl3': ('F', 'critical', 'SSL 3.0 is accepted'),
    'rc4': ('F', 'critical', 'RC4 cipher suites are accepted'),
    'null': ('F', 'critical', 'NULL (unencrypted) cipher suites are accepted'),
    'export': ('F', 'critical', 'EXPORT cipher suites are accepted'),
    'no_modern': ('F', 'critical', 'Neither TLS 1.2 nor TLS 1.3 is accepted'),
    'md5_sig': ('F', 'critical', 'The certificate is signed with MD5'),
    'rsa_lt1024': ('F', 'critical', 'The certificate key is RSA below 1024 bits'),
    'tls10': ('C', 'high', 'TLS 1.0 is accepted'),
    'tls11': ('C', 'high', 'TLS 1.1 is accepted'),
    '3des': ('C', 'high', '3DES cipher suites are accepted'),
    'weak_rsa': ('C', 'high', 'The certificate key is RSA below 2048 bits'),
    'weak_ec': ('C', 'high', 'The certificate key is EC below P-256'),
    'sha1_sig': ('C', 'high', 'The certificate is signed with SHA-1'),
    'static_rsa': ('B', 'medium', 'Static RSA key exchange is accepted (no forward secrecy)'),
    'cbc': ('B', 'medium', 'ECDHE + CBC suites are accepted on TLS 1.2 (AEAD only is the baseline)'),
    'dhe': ('B', 'medium', 'Finite-field DHE suites are accepted on TLS 1.2 (ECDHE + AEAD only is the baseline)'),
    'no_tls13': ('B', 'medium', 'TLS 1.3 is not accepted'),
    'hsts_missing': ('B', 'medium', 'No HSTS header on HTTPS'),
    'hsts_short': ('B', 'low', 'HSTS max-age below 180 days'),
    'client_order': (None, 'info', 'The server follows the client\'s cipher order'),
    'no_stapling': (None, 'info', 'No OCSP response stapled'),
}

AEAD_LIST = 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256'
SCH = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL'
WIN_PROTO = {'ssl3': 'SSL 3.0', 'tls10': 'TLS 1.0', 'tls11': 'TLS 1.1'}
WIN_SUITES = {'static_rsa': 'TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_CBC_SHA256, TLS_RSA_WITH_AES_128_CBC_SHA256, TLS_RSA_WITH_AES_256_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA',
              'cbc': 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (and the ECDSA ones)',
              'dhe': 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (and the DHE CBC ones)',
              '3des': 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', 'rc4': 'TLS_RSA_WITH_RC4_128_SHA, TLS_RSA_WITH_RC4_128_MD5', 'null': 'TLS_RSA_WITH_NULL_SHA256, TLS_RSA_WITH_NULL_SHA', 'export': 'every *_EXPORT_* suite'}
KEYFIX = 'Issue the next certificate with a NEW key of RSA 2048+ (3072 for long-lived) or EC P-256 / P-384, signed with SHA-256 or stronger (Certificates -> Issuance), then install it and re-scan.'


def _windows(code):
    if code in WIN_PROTO:
        p = WIN_PROTO[code]
        return ("New-Item '%s\\Protocols\\%s\\Server' -Force | Out-Null; Set-ItemProperty '%s\\Protocols\\%s\\Server' -Name Enabled -Value 0 -Type DWord; "
                "Set-ItemProperty '%s\\Protocols\\%s\\Server' -Name DisabledByDefault -Value 1 -Type DWord   # reboot; check old clients first" % (SCH, p, SCH, p, SCH, p))
    if code == 'no_modern':
        return "Enable TLS 1.2: Set-ItemProperty '%s\\Protocols\\TLS 1.2\\Server' -Name Enabled -Value 1 (and DisabledByDefault 0), reboot" % SCH
    if code == 'no_tls13':
        return 'TLS 1.3 needs Windows Server 2022 or later (IIS / HTTP.sys enable it by default there); plan the OS upgrade - Server 2019 and older cannot.'
    if code in WIN_SUITES:
        return ('Remove the suites: Disable-TlsCipherSuite -Name <suite> for each of %s (or set the order in Group Policy: Computer Configuration -> '
                'Administrative Templates -> Network -> SSL Configuration Settings -> SSL Cipher Suite Order, ECDHE + GCM first, nothing else), then reboot' % WIN_SUITES[code])
    if code in ('hsts_missing', 'hsts_short'):
        return 'IIS 10 (1709+): IIS Manager -> the site -> HSTS... -> Enable, Max-Age 31536000, IncludeSubDomains, redirect HTTP to HTTPS (or add the response header Strict-Transport-Security: max-age=31536000; includeSubDomains)'
    return None


def fix_for(code, target):
    """the fix as text for a person, for the device kind (deploy_target); nothing here runs it"""
    t = target or 'none'
    if code in ('weak_rsa', 'weak_ec', 'rsa_lt1024', 'sha1_sig', 'md5_sig'):
        return KEYFIX
    if code == 'client_order':
        return {'linux-nginx': 'ssl_prefer_server_ciphers on;', 'linux-apache': 'SSLHonorCipherOrder on', 'iis': 'Windows uses the server order from the SSL Cipher Suite Order policy',
                'exchange': 'Windows uses the server order from the SSL Cipher Suite Order policy'}.get(t, 'Make the server prefer its own cipher order (ECDHE + AEAD first).')
    if code == 'no_stapling':
        return {'linux-nginx': 'ssl_stapling on; ssl_stapling_verify on; resolver <internal DNS>;', 'linux-apache': 'SSLUseStapling on + SSLStaplingCache shmcb:/var/run/ocsp(128000)',
                'iis': 'IIS staples OCSP by default when the server can reach the CA\'s OCSP responder - check outbound access to it'}.get(t, 'Turn on OCSP stapling where the platform offers it (optional).')
    if t in ('iis', 'exchange'):
        w = _windows(code)
        if w:
            return w + ('  - Exchange: follow Microsoft\'s "Exchange Server TLS guidance" (also .NET SchUseStrongCrypto = 1)' if t == 'exchange' else '')
    if t == 'linux-nginx':
        if code in ('ssl3', 'tls10', 'tls11', 'no_modern', 'no_tls13'):
            return 'ssl_protocols TLSv1.2 TLSv1.3;   (in the server / http block), then nginx -t && systemctl reload nginx'
        if code in ('static_rsa', 'cbc', 'dhe', '3des', 'rc4', 'null', 'export'):
            return 'ssl_ciphers ' + AEAD_LIST + '; ssl_prefer_server_ciphers on;   then nginx -t && systemctl reload nginx'
        if code in ('hsts_missing', 'hsts_short'):
            return 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;   then nginx -t && systemctl reload nginx'
    if t == 'linux-apache':
        if code in ('ssl3', 'tls10', 'tls11', 'no_modern', 'no_tls13'):
            return 'SSLProtocol -all +TLSv1.2 +TLSv1.3   (mod_ssl), then apachectl configtest && systemctl reload httpd'
        if code in ('static_rsa', 'cbc', 'dhe', '3des', 'rc4', 'null', 'export'):
            return 'SSLCipherSuite ' + AEAD_LIST + '  +  SSLHonorCipherOrder on, then apachectl configtest && systemctl reload httpd'
        if code in ('hsts_missing', 'hsts_short'):
            return 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"   (mod_headers), then reload'
    if t == 'fortigate':
        if code in ('ssl3', 'tls10', 'tls11', 'no_modern', 'no_tls13', 'static_rsa', 'cbc', 'dhe', '3des', 'rc4', 'null', 'export'):
            return ('Administration: config system global / set admin-https-ssl-versions tlsv1-2 tlsv1-3 / set strong-crypto enable / end;  '
                    'SSL-VPN: config vpn ssl settings / set ssl-min-proto-ver tls1-2 / end;  a VIP with SSL offload: config firewall vip / edit <vip> / '
                    'set ssl-min-version tls-1.2 / set ssl-algorithm high / end')
        if code in ('hsts_missing', 'hsts_short'):
            return 'config system global / set admin-hsts-max-age 31536000 / end   (administration); a VIP with SSL offload: config firewall vip / edit <vip> / set ssl-hsts enable / set ssl-hsts-age 31536000 / end'
    if t == 'paloalto':
        if code in ('ssl3', 'tls10', 'tls11', 'no_modern', 'no_tls13', 'static_rsa', 'cbc', 'dhe', '3des', 'rc4', 'null', 'export'):
            return ('Device -> Certificate Management -> SSL/TLS Service Profile (the one bound to the portal / admin UI) -> Min Version TLSv1.2, Max Version Max; '
                    'CLI: set shared ssl-tls-service-profile <name> protocol-settings min-version tls1-2 enc-algo-3des no enc-algo-rc4 no keyxchg-algo-rsa no, then commit')
        if code in ('hsts_missing', 'hsts_short'):
            return 'Set the Strict-Transport-Security response header on the server behind it (PAN-OS does not add HSTS to a forwarded site).'
    if t == 'f5':
        if code in ('ssl3', 'tls10', 'tls11', 'no_modern', 'no_tls13', 'static_rsa', 'cbc', 'dhe', '3des', 'rc4', 'null', 'export'):
            return "tmsh modify ltm profile client-ssl <profile> options { no-ssl no-tlsv1 no-tlsv1.1 } ciphers 'ECDHE+AES-GCM:ECDHE+CHACHA20' ; tmsh save sys config"
        if code in ('hsts_missing', 'hsts_short'):
            return 'HTTP profile -> HSTS: Mode enabled, Maximum Age 31536000, Include Subdomains (tmsh modify ltm profile http <p> hsts { mode enabled maximum-age 31536000 include-subdomains enabled })'
    if t in ('h3c', 'h3c-wx'):
        if code in ('ssl3', 'tls10', 'tls11', 'no_modern', 'no_tls13', 'static_rsa', 'cbc', 'dhe', '3des', 'rc4', 'null', 'export'):
            return ('system-view ; ssl version tls1.0 tls1.1 disable ; ssl server-policy <name> / ciphersuite ecdhe_rsa_aes_256_gcm_sha384 ecdhe_rsa_aes_128_gcm_sha256 ; '
                    'ip https ssl-server-policy <name> ; save   (Comware; the same on the WX wireless controllers - check the release notes for TLS 1.3)')
        if code in ('hsts_missing', 'hsts_short'):
            return 'The Comware web interface has no HSTS setting - manage the device over the management network only.'
    generic = {
        'ssl3': 'Turn off SSL 3.0 on the service.', 'tls10': 'Turn off TLS 1.0 on the service (allow TLS 1.2 and 1.3 only).', 'tls11': 'Turn off TLS 1.1 on the service (allow TLS 1.2 and 1.3 only).',
        'no_modern': 'Enable TLS 1.2 (and 1.3) on the service; the software may need an update.', 'no_tls13': 'Enable TLS 1.3 (it may need a newer version of the software).',
        'static_rsa': 'Remove the TLS_RSA_* (static RSA) suites: allow ECDHE + AEAD (GCM / ChaCha20) only.', 'cbc': 'Remove the ECDHE + CBC suites: allow ECDHE + AEAD (GCM / ChaCha20) only.',
        'dhe': 'Remove the DHE suites: allow ECDHE + AEAD only.', '3des': 'Remove the 3DES suites.', 'rc4': 'Remove the RC4 suites.', 'null': 'Remove the NULL suites.', 'export': 'Remove the EXPORT suites.',
        'hsts_missing': 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.', 'hsts_short': 'Raise the HSTS max-age to at least 15552000 (180 days); 31536000 is usual.',
    }
    return generic.get(code, 'Set the device kind (deploy target) on the endpoint to get its exact fix.')


def _st(x):
    return (x or {}).get('state') or 'not-read'


def grade_one(ep, sc, pol):
    target = ep.get('deploy_target') or 'none'
    row = {'id': ep['id'], 'label': ep.get('label') or (str(ep['host']) + ':' + str(ep['port'])), 'host': ep['host'], 'port': ep['port'], 'sni': ep.get('sni') or '',
           'deploy_target': target, 'deploy_target_name': TARGET_NAMES.get(target, target), 'critical': bool(ep.get('critical')), 'owner': ep.get('owner') or '',
           'asset_id': ep.get('asset_id') or '', 'public': ep.get('public'), 'public_why': ep.get('public_why') or '', 'state': 'not-scanned', 'grade': None,
           'reasons': [], 'not_tested': [], 'complete': False, 'matrix': None, 'scanned_at': None}
    if not sc:
        row['why'] = 'not scanned yet - Scan now'
        return row
    row['scanned_at'] = sc.get('at')
    if not sc.get('ok'):
        row['state'] = 'unreachable'
        row['why'] = 'not read: ' + str(sc.get('error') or 'no answer')[:200]
        return row
    row['state'] = 'graded'
    P, S, G = sc.get('protocols') or {}, sc.get('suites') or {}, sc.get('groups') or {}
    row['matrix'] = {'protocols': [{'id': k, 'label': n, 'state': _st(P.get(k)), 'why': (P.get(k) or {}).get('why') or '', 'cipher': (P.get(k) or {}).get('cipher')} for k, n in PROTO],
                     'suites': [{'id': k, 'label': n, 'state': _st(S.get(k)), 'why': (S.get(k) or {}).get('why') or '', 'cipher': (S.get(k) or {}).get('cipher')} for k, n in SUITE],
                     'groups': [{'id': k, 'label': n, 'state': _st(G.get(k)), 'why': (G.get(k) or {}).get('why') or ''} for k, n in GROUP]}
    row['order'], row['ocsp_stapled'], row['hybrid_pq'], row['cert'], row['negotiated'] = sc.get('order'), sc.get('ocsp_stapled'), sc.get('hybrid_pq') or 'not-read', sc.get('cert'), sc.get('negotiated')
    row['hsts'] = sc.get('hsts')
    reasons = []

    def add(code, evidence):
        cap, sev, title = RULES[code]
        reasons.append({'code': code, 'cap': cap, 'severity': sev, 'title': title, 'evidence': [e for e in evidence if e][:4], 'fix': fix_for(code, target)})
    for k, n in PROTO:
        if _st(P.get(k)) in ('not-testable', 'not-read'):
            row['not_tested'].append({'item': n, 'why': (P.get(k) or {}).get('why') or 'not read'})
    for k, n in SUITE:
        if _st(S.get(k)) in ('not-testable', 'not-read'):
            row['not_tested'].append({'item': n + ' suites', 'why': (S.get(k) or {}).get('why') or 'not read'})
    for k in ('ssl3', 'tls10', 'tls11'):
        if _st(P.get(k)) == 'accepted':
            add(k, ['negotiated ' + str((P.get(k) or {}).get('cipher') or '')])
    if _st(P.get('tls12')) != 'accepted' and _st(P.get('tls13')) != 'accepted' and _st(P.get('tls12')) == 'refused' and _st(P.get('tls13')) == 'refused':
        add('no_modern', ['TLS 1.2 and TLS 1.3 refused'])
    if _st(P.get('tls13')) == 'refused':
        add('no_tls13', ['a TLS 1.3-only offer was refused'])
    for k in ('rc4', 'null', 'export', '3des', 'static_rsa', 'dhe'):
        if _st(S.get(k)) == 'accepted':
            add(k, ['the server chose ' + str((S.get(k) or {}).get('cipher') or '')])
    if _st(S.get('ecdhe_cbc')) == 'accepted':
        add('cbc', ['the server chose ' + str((S.get('ecdhe_cbc') or {}).get('cipher') or '')])
    c = sc.get('cert') or {}
    ka, kb, sig = str(c.get('key_alg') or ''), int(c.get('key_bits') or 0), str(c.get('sig_alg') or '').lower()
    if ka in ('rsa', 'rsa-pss') and 0 < kb < 1024:
        add('rsa_lt1024', ['RSA ' + str(kb)])
    elif ka in ('rsa', 'rsa-pss') and 0 < kb < 2048:
        add('weak_rsa', ['RSA ' + str(kb)])
    if ka == 'ec' and 0 < kb < 256:
        add('weak_ec', ['EC ' + str(c.get('curve') or kb)])
    if 'md5' in sig:
        add('md5_sig', [c.get('sig_alg')])
    elif 'sha1' in sig:
        add('sha1_sig', [c.get('sig_alg')])
    if not c:
        row['not_tested'].append({'item': 'Certificate', 'why': 'the certificate was not read'})
    h = sc.get('hsts') or {}
    need_hsts = ep.get('public') is True or bool(pol.get('hsts_internal'))
    if h.get('state') == 'present' and h.get('max_age') is not None and h['max_age'] < HSTS_MIN and need_hsts:
        add('hsts_short', ['max-age=' + str(h['max_age'])])
    elif h.get('state') == 'absent' and need_hsts:
        add('hsts_missing', ['HEAD / answered ' + str(h.get('status') or '') + ' without Strict-Transport-Security' + ('' if ep.get('public') is True else ' (the policy requires HSTS on internal endpoints)')])
    elif h.get('state') in ('error',) and need_hsts:
        row['not_tested'].append({'item': 'HSTS', 'why': h.get('why') or 'not read'})
    if (sc.get('order') or {}).get('state') == 'client':
        add('client_order', [(sc.get('order') or {}).get('why')])
    if sc.get('ocsp_stapled') is False:
        add('no_stapling', ['no OCSP response in the handshake'])
    # the policy's exclusions: a named check (or the whole endpoint) accepted with a reason - shown, not counted
    for x in pol.get('exclusions') or []:
        if x.get('endpoint_id') != ep['id']:
            continue
        codes = x.get('checks') or []
        for r in reasons:
            if not codes or r['code'] in codes:
                r['excluded'] = True
                r['exclusion'] = {'reason': x.get('reason'), 'by': x.get('by'), 'at': x.get('at')}
        if not codes:
            row['excluded'] = {'reason': x.get('reason'), 'by': x.get('by'), 'at': x.get('at')}
    caps = [r['cap'] for r in reasons if r['cap'] and not r.get('excluded')]
    row['grade'] = min(caps, key=lambda g: RANK[g]) if caps else 'A'
    row['capped_by'] = [r['code'] for r in reasons if r['cap'] == row['grade'] and not r.get('excluded')] if caps else []
    sevr = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
    row['reasons'] = sorted(reasons, key=lambda r: (bool(r.get('excluded')), sevr.get(r['severity'], 5)))
    row['complete'] = not row['not_tested']
    return row


def fleet_rows(fleet):
    """the fleet-side settings, each labelled with where it was read (no guess: a value not read is said)"""
    out = []
    for d in (fleet or {}).get('fortigate') or []:
        g, v = d.get('global') or {}, d.get('sslvpn') or {}
        src = 'FortiGate configuration (SIEM, FortiManager read-only)'
        ver = str(g.get('admin-https-ssl-versions') or '')
        if 'admin-https-ssl-versions' in g:
            bad = [x for x in ver.split() if x in ('tlsv1-0', 'tlsv1-1', 'sslv3')]
            out.append({'source': src, 'device': d.get('name'), 'ip': d.get('ip') or '', 'setting': 'admin-https-ssl-versions', 'value': ver or '(default)',
                        'ok': not bad, 'fix': None if not bad else fix_for('tls10', 'fortigate')})
        if 'strong-crypto' in g:
            ok = g.get('strong-crypto') == 'enable'
            out.append({'source': src, 'device': d.get('name'), 'ip': d.get('ip') or '', 'setting': 'strong-crypto', 'value': g.get('strong-crypto'), 'ok': ok,
                        'fix': None if ok else 'config system global / set strong-crypto enable / end'})
        if v and v.get('status') != 'disable' and 'ssl-min-proto-ver' in v:
            mv = str(v.get('ssl-min-proto-ver') or '')
            ok = mv in ('tls1-2', 'tls1-3')
            out.append({'source': src, 'device': d.get('name'), 'ip': d.get('ip') or '', 'setting': 'SSL-VPN ssl-min-proto-ver', 'value': mv or '(not set)', 'ok': ok,
                        'fix': None if ok else 'config vpn ssl settings / set ssl-min-proto-ver tls1-2 / end'})
        for k in ('global', 'sslvpn'):
            if k in (d.get('unread') or {}):
                out.append({'source': src, 'device': d.get('name'), 'ip': d.get('ip') or '', 'setting': k, 'value': 'not read: ' + str(d['unread'][k])[:120], 'ok': None, 'fix': None})
    for w in (fleet or {}).get('windows') or []:
        for c in w.get('checks') or []:
            st = c.get('state')
            out.append({'source': 'Windows SCHANNEL (Baseline Hardening, Windows agent)', 'device': w.get('name'), 'ip': w.get('ip') or '', 'asset_id': w.get('id'),
                        'setting': c.get('title') or c.get('id'), 'value': c.get('evidence') or st, 'ok': True if st == 'pass' else False if st == 'fail' else None,
                        'fix': c.get('fix') if st == 'fail' else None})
    for s in (fleet or {}).get('azure') or []:
        tv = s.get('tls_min')
        try:
            num = float(str(tv).lower().replace('tls', '').replace('_', '.').strip()) if tv not in (None, '') else None
        except ValueError:
            num = None
        out.append({'source': 'Azure data store minimum TLS (Azure Cloud Servers, Resource Graph read)', 'device': s.get('name'), 'ip': '', 'setting': (s.get('kind_label') or s.get('kind') or '') + ' minimum TLS',
                    'value': tv if tv not in (None, '') else 'not reported', 'ok': None if num is None else num >= 1.2,
                    'fix': None if num is None or num >= 1.2 else 'Azure portal -> the resource -> Configuration / Networking -> Minimum TLS version 1.2 (then the next Azure read verifies it)'})
    return out


def grade(req):
    eps = [e for e in (req.get('endpoints') or []) if not e.get('retired')]
    scans, pol = req.get('scans') or {}, req.get('policy') or {}
    rows = [grade_one(e, scans.get(e['id']), pol) for e in eps]
    counts = {'A': 0, 'B': 0, 'C': 0, 'F': 0, 'not_graded': 0, 'excluded': 0, 'incomplete': 0, 'hybrid_pq': 0, 'tls13': 0}
    by_code = {}
    for r in rows:
        if r.get('excluded'):
            counts['excluded'] += 1
            continue
        if r['grade']:
            counts[r['grade']] += 1
            if not r['complete']:
                counts['incomplete'] += 1
            if r.get('hybrid_pq') == 'yes':
                counts['hybrid_pq'] += 1
            if any(p['id'] == 'tls13' and p['state'] == 'accepted' for p in (r.get('matrix') or {}).get('protocols') or []):
                counts['tls13'] += 1
        else:
            counts['not_graded'] += 1
        for x in r['reasons']:
            if not x.get('excluded') and x['cap']:
                b = by_code.setdefault(x['code'], {'code': x['code'], 'title': x['title'], 'cap': x['cap'], 'endpoints': 0})
                b['endpoints'] += 1
    rows.sort(key=lambda r: (RANK.get(r['grade'] or '', 9), not r['critical'], r['label']))
    return {'ok': True, 'endpoints': rows, 'counts': counts, 'by_code': sorted(by_code.values(), key=lambda b: (RANK[b['cap']], -b['endpoints'])),
            'fleet': fleet_rows(req.get('fleet')), 'rules': {k: {'cap': v[0], 'severity': v[1], 'title': v[2]} for k, v in RULES.items()},
            'baseline': ['TLS 1.3 preferred; TLS 1.2 allowed with ECDHE + AEAD only', 'No SSL 3.0, TLS 1.0 or TLS 1.1', 'No RC4, 3DES, NULL, EXPORT or static RSA key exchange',
                         'RSA >= 2048 or EC >= P-256', 'SHA-256 or stronger signatures', 'HSTS on public HTTPS' + (' and internal HTTPS (policy)' if pol.get('hsts_internal') else '')]}


OPS = {'tls.grade': grade}
