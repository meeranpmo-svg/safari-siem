# Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
"""Post-quantum readiness - the cryptographic inventory (CBOM), its classification, the priority and the roadmap
(engine/pqc.js gathers the facts the platform READ, this module decides, Node.js commits). It reads only what it is given,
guesses nothing and writes nothing.

  pqc.assess {assets, lifetimes, vendors, milestones, sources, now} -> rows (one per crypto asset, each algorithm classified),
                                                                      summary (% vulnerable / hybrid / PQ, by kind), priority
                                                                      list, roadmap (five phases with progress and milestones)

Classification of each algorithm by its use:
  quantum-vulnerable   RSA, finite-field DH, ECDH / ECDHE (X25519, P-256 ...), ECDSA, Ed25519 / Ed448, DSA - for key exchange
                       or signatures (Shor's algorithm)
  hybrid-pq            an ML-KEM hybrid group (X25519MLKEM768, SecP256r1MLKEM768, mlkem768x25519 / sntrup761x25519 for SSH,
                       an IKEv2 additional key exchange with ML-KEM) negotiated or accepted
  pq                   ML-KEM, ML-DSA, SLH-DSA alone (FIPS 203 / 204 / 205)
  symmetric-ok         AES-256, ChaCha20, SHA-384 / SHA-512
  symmetric-info       AES-128 and SHA-256: acceptable, flagged for long-lived data in the PQ era (Grover halves the margin)
  symmetric-bad        3DES, DES, RC4, MD5, SHA-1, NULL
  not-read             the platform could not read it - never counted as safe
A row is PQ when every asymmetric algorithm read is PQ; HYBRID when its key exchange is hybrid-PQ (signatures may still be
classical - named); VULNERABLE when a quantum-vulnerable algorithm protects it with no hybrid key exchange; NOT READ when no
asymmetric algorithm was read; MANAGED for a service run by its vendor (Microsoft 365), which has no score.

Priority 0-100, with named points: data lifetime (short 8, medium 18, long 28, very long 35) + exposure (internet-facing 25,
internal 10, not known 15) + algorithm (vulnerable key exchange 25 - harvest now, decrypt later; vulnerable signature only 15;
not read 15; hybrid 5; PQ 0) + vendor support (supported 15 - it can be done now; planned 10; not known 8; not supported 3) +
sensitivity (high +10, low -5), capped 0-100. Standard library only.
"""

LIFETIME_PTS = {'short': 8, 'medium': 18, 'long': 28, 'very_long': 35}
DEFAULT_LIFETIME = {'tls-endpoint': 'medium', 'certificate': 'medium', 'ca': 'long', 'ssh': 'short', 'ipsec': 'long', 'azure-store': 'long', 'backup': 'very_long', 'saas': 'medium'}
KIND_LABEL = {'tls-endpoint': 'TLS endpoints', 'certificate': 'Certificates', 'ca': 'Certification authorities', 'ssh': 'SSH services (network devices)',
              'ipsec': 'IPsec VPN tunnels (FortiGate)', 'azure-store': 'Azure data stores', 'backup': 'Backup vaults (Azure)', 'saas': 'Microsoft 365 (managed by Microsoft)'}
KINDS = list(KIND_LABEL)
VENDOR_PTS = {'supported': 15, 'planned': 10, 'unknown': 8, 'not-supported': 3}
HYBRID_GROUPS = ('x25519mlkem768', 'secp256r1mlkem768', 'secp384r1mlkem1024', 'x448mlkem1024', 'p256mlkem768')
PQ_SIG = ('ml-dsa', 'slh-dsa', 'mldsa', 'slhdsa')
STATUS_ORDER = ['vulnerable', 'not-read', 'hybrid', 'pq', 'managed']
# IKE Diffie-Hellman groups (IANA): MODP and ECP are quantum-vulnerable; 35-37 are ML-KEM (RFC 9370 additional key exchanges)
DH_GROUPS = {1: 'MODP-768', 2: 'MODP-1024', 5: 'MODP-1536', 14: 'MODP-2048', 15: 'MODP-3072', 16: 'MODP-4096', 17: 'MODP-6144', 18: 'MODP-8192',
             19: 'ECP-256', 20: 'ECP-384', 21: 'ECP-521', 27: 'brainpool-224', 28: 'brainpool-256', 29: 'brainpool-384', 30: 'brainpool-512',
             31: 'Curve25519', 32: 'Curve448', 35: 'ML-KEM-512', 36: 'ML-KEM-768', 37: 'ML-KEM-1024'}


def alg(use, name, cls, why=''):
    return {'use': use, 'alg': name, 'class': cls, 'why': why}


def classify_asym(name, use):
    """a key or signature algorithm name as read (rsa / ec / ed25519 / ml-dsa-65 / ssh-rsa / ecdsa-sha2-nistp256 ...)"""
    n = str(name or '').lower()
    if not n:
        return alg(use, 'not read', 'not-read')
    if any(p in n for p in PQ_SIG) or n.startswith('ml-kem') or n.startswith('mlkem'):
        return alg(use, name, 'pq', 'NIST FIPS 203 / 204 / 205 algorithm')
    if any(k in n for k in ('rsa', 'ecdsa', 'ec', 'ed25519', 'ed448', 'dsa', 'dh', 'x25519', 'p-256', 'p-384', 'ecp', 'modp', 'curve')):
        return alg(use, name, 'quantum-vulnerable', 'broken by a large quantum computer (Shor)')
    return alg(use, name, 'not-read', 'not a recognised algorithm')


def classify_sym(name):
    n = str(name or '').lower().replace('_', '-')
    if not n:
        return None
    if any(b in n for b in ('3des', 'des-cbc3', 'des-ede', 'rc4', 'null', 'md5')) or n in ('des', 'des-cbc') or n.startswith('des-'):
        return alg('symmetric', name, 'symmetric-bad', 'broken or too weak today')
    if n in ('sha1', 'sha-1'):
        return alg('symmetric', name, 'symmetric-bad', 'SHA-1 is broken for signatures / weak for integrity')
    if 'aes256' in n or 'aes-256' in n or 'chacha20' in n:
        return alg('symmetric', name, 'symmetric-ok', 'AES-256 / ChaCha20 keep a 128-bit margin against Grover')
    if 'aes128' in n or 'aes-128' in n:
        return alg('symmetric', name, 'symmetric-info', 'AES-128 is acceptable; prefer AES-256 for data that must stay secret for decades')
    if n in ('sha384', 'sha512', 'sha-384', 'sha-512'):
        return alg('symmetric', name, 'symmetric-ok', 'SHA-384+')
    if n in ('sha256', 'sha-256'):
        return alg('symmetric', name, 'symmetric-info', 'SHA-256 is acceptable; SHA-384+ preferred for long-lived assets')
    return None


def sig_alg(name):
    """a certificate signature algorithm (sha256WithRSAEncryption, ecdsa-with-SHA384, ML-DSA-65, sha256RSA ...)"""
    n = str(name or '').lower()
    if not n:
        return [alg('signature', 'not read', 'not-read')]
    out = [classify_asym(n, 'signature')]
    for h in ('sha512', 'sha384', 'sha256', 'sha1', 'md5'):
        if h in n.replace('-', ''):
            s = classify_sym(h)
            if s:
                s['use'] = 'hash'
                out.append(s)
            break
    return out


def key_alg(name, bits=None, curve=None):
    n = str(name or '').lower()
    if not n:
        return alg('certificate key', 'not read', 'not-read')
    label = (n.upper() + (' ' + str(bits) if bits else '') + (' ' + str(curve) if curve else '')).strip()
    a = classify_asym(n, 'certificate key')
    a['alg'] = label
    return a


def tls_algs(f):
    out = []
    for g in f.get('groups_accepted') or []:
        gl = str(g).lower()
        out.append(alg('key exchange', g, 'hybrid-pq', 'ML-KEM hybrid group') if gl in HYBRID_GROUPS else classify_asym('ecdh ' + g, 'key exchange'))
        out[-1]['alg'] = g
    for k in f.get('tls12_kex') or []:
        out.append(alg('key exchange', {'ECDHE': 'ECDHE (TLS 1.2)', 'DHE': 'DHE (TLS 1.2)', 'RSA': 'RSA key transport (TLS 1.2)'}.get(k, k), 'quantum-vulnerable', 'broken by a large quantum computer (Shor)'))
    if f.get('hybrid') in ('not-testable', 'not-read'):
        out.append(alg('key exchange', 'hybrid PQ group', 'not-read', 'not testable on this server\'s OpenSSL' if f.get('hybrid') == 'not-testable' else 'not read'))
    if not out:
        out.append(alg('key exchange', 'not read', 'not-read'))
    out.append(key_alg(f.get('key_alg'), f.get('key_bits'), f.get('curve')))
    out.extend(sig_alg(f.get('sig_alg')))
    for c in f.get('ciphers') or []:
        s = classify_sym(c)
        if s:
            out.append(s)
    return out


def ipsec_algs(f):
    out = []
    dh = [int(x) for x in (f.get('dhgrp') or []) if str(x).isdigit()]
    for g in dh:
        nm = DH_GROUPS.get(g, 'group ' + str(g))
        out.append(alg('key exchange', 'IKE DH ' + nm, 'pq' if g in (35, 36, 37) else 'quantum-vulnerable', '' if g in (35, 36, 37) else 'broken by a large quantum computer (Shor)'))
    ake = [str(x).lower() for x in (f.get('addke') or []) if x]
    if ake:
        hyb = any('mlkem' in a or 'ml-kem' in a or a in ('35', '36', '37') for a in ake)
        out.append(alg('key exchange', 'IKEv2 additional key exchange ' + ' '.join(ake), 'hybrid-pq' if hyb else 'quantum-vulnerable', 'RFC 9370 hybrid' if hyb else ''))
    if not dh and not ake:
        out.append(alg('key exchange', 'not read', 'not-read', f.get('why') or 'the phase 1 proposal was not read'))
    am = str(f.get('authmethod') or '').lower()
    if am == 'signature':
        out.append(alg('authentication', 'certificate signature (RSA / ECDSA)', 'quantum-vulnerable', 'the peer certificates are classical'))
    elif am == 'psk':
        out.append(alg('authentication', 'pre-shared key', 'symmetric-info', 'not broken by Shor; as strong as the key - use a long random key'))
    for tok in f.get('proposals') or []:
        for part in str(tok).lower().replace('prf', '-').split('-'):
            s = classify_sym(part)
            if s and not any(x['alg'] == s['alg'] for x in out):
                out.append(s)
    for p2 in f.get('phase2') or []:
        pf = [int(x) for x in str(p2.get('dhgrp') or '').split() if x.isdigit()]
        if p2.get('pfs') == 'enable' and pf:
            for g in pf:
                out.append(alg('key exchange (phase 2 PFS)', 'DH ' + DH_GROUPS.get(g, str(g)), 'pq' if g in (35, 36, 37) else 'quantum-vulnerable'))
    return out


def ssh_algs(f):
    out = []
    kt, bits = str(f.get('host_key_type') or ''), f.get('host_key_bits')
    out.append(classify_asym(kt, 'host key') if kt else alg('host key', 'not read', 'not-read', 'the SSH host key was not read - trust it under SSH host key'))
    if kt and bits:
        out[-1]['alg'] = kt + ' ' + str(bits)
    kx = str(f.get('kex') or '')
    if not kx:
        out.append(alg('key exchange', 'not read', 'not-read', f.get('kex_why') or 'not read'))
    elif 'mlkem' in kx.lower() or 'sntrup' in kx.lower():
        out.append(alg('key exchange', kx, 'hybrid-pq', 'hybrid post-quantum SSH key exchange'))
    else:
        out.append(alg('key exchange', kx, 'quantum-vulnerable', 'broken by a large quantum computer (Shor)'))
    c = classify_sym(f.get('cipher'))
    if c:
        out.append(c)
    return out


def azure_algs(f):
    out = []
    tv = f.get('tls_min')
    if tv in (None, ''):
        out.append(alg('key exchange (TLS in transit)', 'minimum TLS not reported', 'not-read'))
    else:
        out.append(alg('key exchange (TLS in transit)', 'TLS minimum ' + str(tv) + ' (classical ECDHE / RSA on the Microsoft endpoint)', 'quantum-vulnerable', 'Azure endpoints use classical key exchange unless Microsoft states otherwise'))
    cmk = f.get('cmk')
    out.append(alg('encryption at rest', 'AES-256 (' + ('customer-managed key' if cmk is True else 'Microsoft-managed key' if cmk is False else 'key source not reported') + ')', 'symmetric-ok',
                   'storage encryption is AES-256; the key wrapping is RSA in Key Vault (classical)'))
    return out


def classify_row(a):
    k, f = a.get('kind'), a.get('facts') or {}
    if k == 'saas':
        return [alg('service', 'managed by Microsoft', 'managed', 'no score - the vendor runs the cryptography')], 'managed'
    if k == 'tls-endpoint':
        al = tls_algs(f)
    elif k in ('certificate', 'ca'):
        al = [key_alg(f.get('key_alg'), f.get('key_bits'), f.get('curve'))] + sig_alg(f.get('sig_alg'))
    elif k == 'ssh':
        al = ssh_algs(f)
    elif k == 'ipsec':
        al = ipsec_algs(f)
    elif k in ('azure-store', 'backup'):
        al = azure_algs(f)
    else:
        al = []
    asym = [x for x in al if x['class'] in ('quantum-vulnerable', 'hybrid-pq', 'pq')]
    kex = [x for x in al if x['use'].startswith('key exchange') and x['class'] in ('quantum-vulnerable', 'hybrid-pq', 'pq')]
    if not asym:
        st = 'not-read'
    elif all(x['class'] == 'pq' for x in asym):
        st = 'pq'
    elif any(x['class'] == 'hybrid-pq' for x in kex):
        st = 'hybrid'
    else:
        st = 'vulnerable'
    return al, st


def priority(a, st, al, lt, vendor):
    pts = []
    lifetime = lt.get('lifetime') or DEFAULT_LIFETIME.get(a['kind'], 'medium')
    pts.append({'name': 'data lifetime: ' + lifetime.replace('_', ' ') + ('' if lt.get('lifetime') else ' (default for ' + KIND_LABEL.get(a['kind'], a['kind']).lower() + ')'), 'points': LIFETIME_PTS[lifetime]})
    inet = a.get('internet')
    pts.append({'name': 'internet-facing' + (' (' + a['internet_why'] + ')' if a.get('internet_why') else '') if inet is True else 'internal' if inet is False else 'exposure not known', 'points': 25 if inet is True else 10 if inet is False else 15})
    kexv = any(x['use'].startswith('key exchange') and x['class'] == 'quantum-vulnerable' for x in al)
    if st == 'pq':
        pts.append({'name': 'algorithm: post-quantum', 'points': 0})
    elif st == 'hybrid':
        pts.append({'name': 'algorithm: hybrid PQ key exchange (classical signatures remain)', 'points': 5})
    elif st == 'not-read':
        pts.append({'name': 'algorithm: not read (treated as vulnerable until read)', 'points': 15})
    elif kexv:
        pts.append({'name': 'algorithm: quantum-vulnerable key exchange (harvest now, decrypt later)', 'points': 25})
    else:
        pts.append({'name': 'algorithm: quantum-vulnerable signature / key', 'points': 15})
    vs = (vendor or {}).get('status') or 'unknown'
    pts.append({'name': 'vendor PQC support: ' + {'supported': 'supported (can act now)', 'planned': 'planned', 'unknown': 'not recorded', 'not-supported': 'not supported'}.get(vs, vs), 'points': VENDOR_PTS.get(vs, 8)})
    sens = lt.get('sensitivity') or 'normal'
    if sens == 'high':
        pts.append({'name': 'sensitivity: high', 'points': 10})
    elif sens == 'low':
        pts.append({'name': 'sensitivity: low', 'points': -5})
    return max(0, min(100, sum(p['points'] for p in pts))), pts, lifetime, sens


def _pct(a, b):
    return None if not b else round(100.0 * a / b, 1)


MILESTONES = {
    1: [('m1a', 'A named owner for the cryptographic inventory'), ('m1b', 'Inventory reviewed with the application and network owners')],
    2: [('m2a', 'Data lifetime of each asset kind agreed with the business'), ('m2b', 'Priority list approved by the CISO')],
    3: [('m3a', 'Crypto-agility required in procurement / RFP templates'), ('m3b', 'Applications change algorithms by configuration (no hard-coded cryptography)')],
    4: [('m4a', 'Hybrid key exchange piloted on one public endpoint'), ('m4b', 'Hybrid key exchange on the inter-site VPNs where the vendor supports it')],
    5: [('m5a', 'PKI plan for ML-DSA / hybrid certificates agreed'), ('m5b', 'A test CA issues PQC certificates in the lab')],
}
PHASES = [(1, 'Inventory'), (2, 'Prioritise'), (3, 'Crypto-agility'), (4, 'Hybrid deployment'), (5, 'PQC certificates and PKI')]


def roadmap(rows, sources, lifetimes, vendors, ms_state, products):
    scored = [r for r in rows if r['status'] != 'managed']
    out = []
    app = [s for s in sources if s.get('applicable', True)]
    read = [s for s in app if s.get('read')]
    m1 = {'value': _pct(len(read), len(app)), 'how': '%d of %d asset kinds read (%s)' % (len(read), len(app), ', '.join(s['label'] + (': ' + s['why'] if not s.get('read') and s.get('why') else '') for s in app if not s.get('read')) or 'every kind read')}
    reviewed = [r for r in scored if (lifetimes.get(r['key']) or {}).get('lifetime')]
    m2 = {'value': _pct(len(reviewed), len(scored)), 'how': '%d of %d assets have an operator-reviewed data lifetime' % (len(reviewed), len(scored))}
    tls = [r for r in scored if r['kind'] == 'tls-endpoint' and r['status'] != 'not-read']
    t13 = [r for r in tls if (r.get('facts') or {}).get('tls13') is True]
    rec = [p for p in products if (vendors.get(p) or {}).get('status') in ('supported', 'planned', 'not-supported')]
    parts = [x for x in (_pct(len(t13), len(tls)), _pct(len(rec), len(products))) if x is not None]
    m3 = {'value': round(sum(parts) / len(parts), 1) if parts else None,
          'how': 'TLS 1.3 on %d of %d endpoints read; vendor PQC support recorded for %d of %d products' % (len(t13), len(tls), len(rec), len(products))}
    pri = [r for r in scored if r['priority'] >= 60]
    hyb = [r for r in pri if r['status'] in ('hybrid', 'pq')]
    m4 = {'value': _pct(len(hyb), len(pri)), 'how': '%d of %d priority assets (score >= 60) use hybrid PQ or PQ' % (len(hyb), len(pri))}
    pki = [r for r in scored if r['kind'] in ('certificate', 'ca') and r['status'] != 'not-read']
    pqc = [r for r in pki if r['status'] == 'pq']
    m5 = {'value': _pct(len(pqc), len(pki)), 'how': '%d of %d certificates / CAs read are signed with ML-DSA / SLH-DSA' % (len(pqc), len(pki))}
    for (n, name), m in zip(PHASES, (m1, m2, m3, m4, m5)):
        mss = [{'id': i, 'title': t, 'done': bool((ms_state.get(i) or {}).get('done')), 'note': (ms_state.get(i) or {}).get('note') or '', 'by': (ms_state.get(i) or {}).get('by'), 'at': (ms_state.get(i) or {}).get('at')}
               for i, t in MILESTONES[n]]
        out.append({'phase': n, 'name': name, 'progress': m['value'], 'how': m['how'] if m['value'] is not None else m['how'] + ' - nothing to measure yet',
                    'milestones': mss, 'milestones_done': sum(1 for x in mss if x['done'])})
    return out


def assess(req):
    assets = [a for a in (req.get('assets') or []) if isinstance(a, dict) and a.get('key') and a.get('kind') in KIND_LABEL]
    lifetimes, ms_state = req.get('lifetimes') or {}, req.get('milestones') or {}
    vendors = {str(v.get('product')): v for v in (req.get('vendors') or []) if v.get('product')}
    sources = req.get('sources') or []
    rows = []
    for a in assets:
        al, st = classify_row(a)
        lt = lifetimes.get(a['key']) or {}
        vend = vendors.get(a.get('product') or '')
        if st == 'managed':
            sc, pts, lifetime, sens = None, [], lt.get('lifetime') or DEFAULT_LIFETIME.get(a['kind'], 'medium'), lt.get('sensitivity') or 'normal'
        else:
            sc, pts, lifetime, sens = priority(a, st, al, lt, vend)
        rows.append({'key': a['key'], 'kind': a['kind'], 'kind_label': KIND_LABEL[a['kind']], 'name': a.get('name') or a['key'], 'where': a.get('where') or '', 'source': a.get('source') or '',
                     'product': a.get('product') or '', 'internet': a.get('internet'), 'facts': a.get('facts') or {}, 'algorithms': al, 'status': st,
                     'symmetric_flags': [x for x in al if x['class'] in ('symmetric-info', 'symmetric-bad')],
                     'priority': sc, 'points': pts, 'lifetime': lifetime, 'lifetime_set': bool(lt.get('lifetime')), 'sensitivity': sens, 'lifetime_note': lt.get('note') or '',
                     'vendor_status': (vend or {}).get('status') or 'unknown', 'read_at': a.get('read_at')})
    rows.sort(key=lambda r: (-(r['priority'] if r['priority'] is not None else -1), r['kind'], r['name']))
    scored = [r for r in rows if r['status'] != 'managed']
    n = len(scored)
    cnt = {s: sum(1 for r in scored if r['status'] == s) for s in ('vulnerable', 'hybrid', 'pq', 'not-read')}
    by_kind = []
    for k in KINDS:
        rk = [r for r in rows if r['kind'] == k]
        if not rk:
            continue
        sk = [r for r in rk if r['status'] != 'managed']
        by_kind.append({'kind': k, 'label': KIND_LABEL[k], 'total': len(rk), 'vulnerable': sum(1 for r in sk if r['status'] == 'vulnerable'), 'hybrid': sum(1 for r in sk if r['status'] == 'hybrid'),
                        'pq': sum(1 for r in sk if r['status'] == 'pq'), 'not_read': sum(1 for r in sk if r['status'] == 'not-read'), 'managed': len(rk) - len(sk)})
    products = sorted({r['product'] for r in rows if r['product']})
    summary = {'assets': len(rows), 'scored': n, 'managed': len(rows) - n, 'counts': cnt,
               'pct': {s: _pct(cnt[s], n) for s in cnt}, 'by_kind': by_kind,
               'symmetric_bad': sum(1 for r in scored if any(x['class'] == 'symmetric-bad' for x in r['algorithms'])),
               'symmetric_info': sum(1 for r in scored if any(x['class'] == 'symmetric-info' for x in r['algorithms'])),
               'priority_high': sum(1 for r in scored if (r['priority'] or 0) >= 60)}
    return {'ok': True, 'rows': rows, 'summary': summary, 'priority': [r for r in scored if r['status'] in ('vulnerable', 'not-read', 'hybrid')][:25],
            'roadmap': roadmap(rows, sources, lifetimes, vendors, ms_state, products), 'products': products, 'kinds': KIND_LABEL,
            'lifetimes': {'defaults': DEFAULT_LIFETIME, 'points': LIFETIME_PTS}}


OPS = {'pqc.assess': assess}
