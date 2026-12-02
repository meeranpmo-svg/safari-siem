// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * DLP detectors - deterministic and validated first, then a small explainable classifier. Pure functions, no I/O.
 *
 *   Saudi National ID / Iqama   10 digits starting 1 (citizen) or 2 (resident) AND the check digit (the Luhn scheme the ID uses:
 *                               digits in odd positions from the left are doubled). A number that fails the check is not counted.
 *   Saudi IBAN                  SA + 2 check digits + 20 characters (24 in all), ISO 13616 mod-97 = 1.
 *   Payment card                13-19 digits, Luhn AND a known issuer range (IIN): Visa, Mastercard (51-55, 2221-2720), Amex,
 *                               Discover, JCB, Diners, UnionPay and a set of mada BINs. Digits inside an IBAN are not a card.
 *   Credentials                 PEM private keys, API key formats (AWS, Anthropic / OpenAI, GitHub, Slack, Google, Stripe, Azure
 *                               storage), password / secret assignments and connection strings with a password (placeholders such as
 *                               <password>, ****, ${VAR} are not counted).
 *   Classification markings     "Top Secret", "Secret", "Strictly / Highly Confidential", "Confidential", "Restricted", "Internal use
 *                               only" and the Arabic markings (سري للغاية، سري، مقيد، داخلي) as a document header or "Classification:" line,
 *                               plus a Microsoft Purview sensitivity label name when the source gives one.
 *   Document classes            customer records, HR / payroll, contract, source code: a linear score over named features (keywords,
 *                               table structure, the validated types above) squashed to 0-1. The weights are set by hand in FEATURES
 *                               below - every point of a score is listed in reasons[], so a person can see why.
 *
 * PDPL: a matched value never leaves this file. scan() returns, per type, the count, at most 3 MASKED samples (10xxxxxx34 - the
 * first two and last two characters) and at most 20 keyed hashes (HMAC-SHA256 with the installation's own key, 16 hex) so the same
 * value can be recognised across findings without being kept. A plain hash of a 10-digit ID could be reversed by trying every
 * number - hence the key. Credentials keep no characters of the secret at all.
 *
 *   scan(text, { hasher, label, name }) → { types: { saudi_id, iqama, iban, card, credential, label }, classes: [...], labels: [...], total }
 *   saudiIdValid(s) · ibanValid(s) · luhn(s) · cardBrand(digits) · mask(v) · classify(text, types) · markings(text)
 */
const crypto = require('node:crypto');

const MAX_TEXT = 2 * 1024 * 1024;
const TYPES = {
  saudi_id: 'Saudi National ID', iqama: 'Iqama (resident ID)', iban: 'Saudi IBAN', card: 'Payment card', credential: 'Credential / secret', label: 'Classification marking',
  customer_records: 'Customer records', hr_payroll: 'HR / payroll records', contract: 'Contract', source_code: 'Source code',
};

function luhn(d) { let t = 0; for (let i = 0; i < d.length; i++) { let n = d.charCodeAt(d.length - 1 - i) - 48; if (n < 0 || n > 9) return false; if (i % 2) { n *= 2; if (n > 9) n -= 9; } t += n; } return d.length > 0 && t % 10 === 0; }
// Saudi National ID / Iqama: 10 digits, 1 or 2 first, check digit by the Luhn scheme (positions 1,3,5,7,9 from the left doubled)
function saudiIdValid(s) { const d = String(s || ''); return /^[12]\d{9}$/.test(d) && luhn(d); }
// ISO 13616: move the first four characters to the end, letters to numbers (A = 10 ...), the remainder mod 97 must be 1
function ibanValid(s) {
  const v = String(s || '').replace(/\s+/g, '').toUpperCase();
  if (!/^SA\d{2}[0-9A-Z]{20}$/.test(v)) return false;
  const r = v.slice(4) + v.slice(0, 4); let m = 0;
  for (const c of r) { const x = c >= 'A' ? String(c.charCodeAt(0) - 55) : c; for (const k of x) m = (m * 10 + (k.charCodeAt(0) - 48)) % 97; }
  return m === 1;
}
const MADA = ['588845', '588846', '588847', '588848', '588849', '588850', '604906', '636120', '589206', '504300', '968201', '968202', '968203', '968204', '968205', '968206', '968207', '968208', '968209', '968210', '968211'];
function cardBrand(d) {
  const n = d.length, p2 = Number(d.slice(0, 2)), p3 = Number(d.slice(0, 3)), p4 = Number(d.slice(0, 4)), p6 = d.slice(0, 6);
  if (MADA.includes(p6) && n === 16) return 'mada';
  if (d[0] === '4' && (n === 13 || n === 16 || n === 19)) return 'Visa';
  if (n === 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))) return 'Mastercard';
  if (n === 15 && (p2 === 34 || p2 === 37)) return 'Amex';
  if (n >= 16 && n <= 19 && (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649))) return 'Discover';
  if (n >= 16 && n <= 19 && p4 >= 3528 && p4 <= 3589) return 'JCB';
  if (n >= 14 && n <= 19 && ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38)) return 'Diners';
  if (n >= 16 && n <= 19 && p2 === 62) return 'UnionPay';
  return null;
}
// 10xxxxxx34: the first two and last two characters, the rest x
function mask(v) { const s = String(v || '').replace(/[\s-]+/g, ''); if (s.length <= 4) return 'x'.repeat(s.length); return s.slice(0, 2) + 'x'.repeat(s.length - 4) + s.slice(-2); }
function makeHasher(key) { const k = key || crypto.randomBytes(32); return (v) => crypto.createHmac('sha256', k).update(String(v)).digest('hex').slice(0, 16); }

const RX = {
  id: /(?<![\d])[12]\d{9}(?![\d])/g,
  iban: /\bSA\d{2}(?:[ ]?[0-9A-Z]{4}){5}\b/gi,
  card: /(?<![\d])\d(?:[ -]?\d){12,18}(?![\d])/g,
  pem: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
  apikey: /\b(AKIA[0-9A-Z]{16}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{36}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[A-Za-z0-9]{24,}|AccountKey=[A-Za-z0-9+/=]{40,})/g,
  assign: /\b(password|passwd|pwd|secret|client_secret|api[_-]?key|token)\s*[:=]\s*["']?([^\s"',;]{4,})|كلمة (?:المرور|السر)\s*[:=]\s*(\S{4,})/gi,
  conn: /\b(?:Password|Pwd)\s*=\s*([^;'"\s]{4,})\s*;/g,
};
const PLACEHOLDER = /^(?:<[^>]*>|\*+|x+|\.+|\$\{[^}]*\}|%[A-Z_]+%|\{\{[^}]*\}\}|changeme|password|secret|null|none|true|false|undefined|example|your[_-]?\w*)$/i;

// header markings: the first lines of a document, or a "Classification:" line anywhere
const MARKS = [['Top Secret', /\btop\s+secret\b|سري\s+للغاية/i], ['Strictly Confidential', /\b(strictly|highly)\s+confidential\b/i], ['Secret', /\bsecret\b|(?<![؀-ۿ])سري(?![؀-ۿ])/i],
  ['Confidential', /\bconfidential\b/i], ['Restricted', /\brestricted\b|مقيد/i], ['Internal', /\binternal\s+use\s+only\b|(?<![؀-ۿ])داخلي(?![؀-ۿ])/i]];
const HEAD = /^[\s[(*#-]*(top secret|strictly confidential|highly confidential|secret|confidential|restricted|internal use only|سري للغاية|سري|مقيد|داخلي)(?=$|[\s\]):\-\u2013\u2014.,/])/i;
const markOf = (s) => { for (const [name, re] of MARKS) if (re.test(s)) return name; return null; };
function markings(text) {
  const t = String(text || '').slice(0, MAX_TEXT), hits = new Set();
  for (const l of t.slice(0, 800).split(/\r?\n/).slice(0, 6)) { const m = HEAD.exec(l); if (m) { const k = markOf(m[1]); if (k) hits.add(k); } }
  const cls = /(?:classification|التصنيف)\s*[:\uff1a]\s*([^\r\n]{3,40})/i.exec(t); if (cls) { const k = markOf(cls[1]); if (k) hits.add(k); }
  return [...hits];
}
const SENSITIVE_LABEL = /confidential|secret|restricted|highly|سري|مقيد/i;

/* the explainable document classifier: [class, feature, weight, test(text, ctx) → boolean | number of times] */
const KW = (re) => (t) => (t.match(re) || []).length;
const FEATURES = [
  ['customer_records', 'customer / client words', 1.2, KW(/\b(customer|client|policy ?holder|account (?:no|number)|subscriber)s?\b|عميل|عملاء/gi), 3],
  ['customer_records', 'a table of records (10+ delimited rows)', 1.5, (t, c) => c.rows >= 10],
  ['customer_records', 'contact columns (e-mail / mobile)', 1.0, (t) => /\b(e-?mail|mobile|phone)\b/i.test(t.slice(0, 400)) && /\b(name|الاسم)\b/i.test(t.slice(0, 400))],
  ['customer_records', 'several validated national IDs / Iqamas', 2.0, (t, c) => c.ids >= 5],
  ['hr_payroll', 'salary / payroll words', 2.0, KW(/\b(salary|salaries|payroll|basic pay|allowance|gosi|deduction|net pay|payslip)\b|راتب|رواتب|بدل/gi), 2],
  ['hr_payroll', 'employee / HR words', 1.0, KW(/\b(employee|staff no|employee id|hr|joining date|grade)\b|موظف/gi), 2],
  ['hr_payroll', 'validated IBANs in a table', 1.5, (t, c) => c.ibans >= 3 && c.rows >= 3],
  ['hr_payroll', 'a table of records (10+ delimited rows)', 0.8, (t, c) => c.rows >= 10],
  ['contract', 'contract wording', 1.6, KW(/\b(hereinafter|this agreement|the parties|first party|second party|governing law|in witness whereof|terms and conditions|effective date)\b|الطرف الأول|الطرف الثاني|عقد/gi), 2],
  ['contract', 'clause numbering', 0.8, (t) => (t.match(/^\s*(?:article|clause|section|البند|المادة)\s+\d+/gim) || []).length >= 3],
  ['source_code', 'code keywords', 1.2, KW(/\b(function|return|import|class|def|public|private|static|const|var|let|#include|namespace|package)\b/g), 8],
  ['source_code', 'lines ending in ; { }', 1.5, (t) => { const L = t.split(/\r?\n/).slice(0, 2000); return L.length >= 10 && L.filter((l) => /[;{}]\s*$/.test(l)).length / L.length >= 0.3; }],
  ['source_code', 'SQL statements', 0.8, KW(/\b(select\s+[\w*, ]+\s+from|insert\s+into|create\s+table|update\s+\w+\s+set)\b/gi), 2],
  ['source_code', 'a credential in the text', 1.0, (t, c) => c.creds > 0],
];
const BIAS = -2.5;
function classify(text, ctx) {
  const t = String(text || '').slice(0, 200000), c = Object.assign({ rows: t.split(/\r?\n/).filter((l) => (l.match(/[,;\t|]/g) || []).length >= 3).length, ids: 0, ibans: 0, creds: 0 }, ctx || {});
  const by = {};
  for (const [cls, name, w, f, cap] of FEATURES) {
    let v = f(t, c); if (typeof v === 'boolean') v = v ? 1 : 0; if (!v) continue;
    const times = Math.min(v, cap || 1), pts = Math.round(w * (cap ? Math.min(1, times / cap) * 2 : 1) * 100) / 100;
    (by[cls] || (by[cls] = [])).push({ feature: name, points: pts });
  }
  const out = [];
  for (const [cls, reasons] of Object.entries(by)) {
    const z = BIAS + reasons.reduce((a, r) => a + r.points, 0), score = Math.round(100 / (1 + Math.exp(-z))) / 100;
    if (score >= 0.6) out.push({ class: cls, name: TYPES[cls], score, reasons });
  }
  return out.sort((a, b) => b.score - a.score);
}

function scan(text, o = {}) {
  const t = String(text == null ? '' : text).slice(0, MAX_TEXT), hash = o.hasher || makeHasher(), types = {};
  const add = (k, v, m, extra) => { const x = types[k] || (types[k] = { type: k, name: TYPES[k], count: 0, masked: [], hashes: [], validated: k !== 'credential' && k !== 'label' }); x.count++; if (x.masked.length < 3 && m && !x.masked.includes(m)) x.masked.push(m); if (v && x.hashes.length < 20) { const h = hash(v); if (!x.hashes.includes(h)) x.hashes.push(h); } if (extra) x[extra[0]] = Object.assign(x[extra[0]] || {}, { [extra[1]]: ((x[extra[0]] || {})[extra[1]] || 0) + 1 }); };
  // IBANs first: their digits are neither an ID nor a card
  let rest = t;
  for (const m of t.matchAll(RX.iban)) { const v = m[0].replace(/\s+/g, '').toUpperCase(); if (ibanValid(v)) add('iban', v, mask(v)); }
  rest = rest.replace(RX.iban, ' ');
  for (const m of rest.matchAll(RX.id)) { if (saudiIdValid(m[0])) add(m[0][0] === '1' ? 'saudi_id' : 'iqama', m[0], mask(m[0])); }
  for (const m of rest.matchAll(RX.card)) { const d = m[0].replace(/\D/g, ''); if (d.length < 13 || d.length > 19 || !luhn(d)) continue; const b = cardBrand(d); if (!b) continue; add('card', d, mask(d), ['brands', b]); }
  for (const m of t.matchAll(RX.pem)) add('credential', null, 'private key (PEM)', ['kinds', 'private_key']);
  for (const m of t.matchAll(RX.apikey)) { const v = m[1]; const kind = /^AKIA/.test(v) ? 'aws_key' : /^sk-ant/.test(v) ? 'anthropic_key' : /^sk-/.test(v) ? 'openai_key' : /^gh/.test(v) ? 'github_token' : /^xox/.test(v) ? 'slack_token' : /^AIza/.test(v) ? 'google_key' : /^sk_live/.test(v) ? 'stripe_key' : 'azure_storage_key'; add('credential', v, kind.replace('_', ' ') + ' (value withheld)', ['kinds', kind]); }
  for (const m of t.matchAll(RX.conn)) { if (PLACEHOLDER.test(m[1])) continue; add('credential', m[1], 'connection string password (value withheld)', ['kinds', 'connection_string']); }
  for (const m of t.replace(RX.conn, ' ').matchAll(RX.assign)) { const v = m[2] || m[3] || ''; if (PLACEHOLDER.test(v.replace(/[;,]$/, ''))) continue; add('credential', v, (m[1] || 'كلمة المرور').toLowerCase() + '=•••• (value withheld)', ['kinds', 'password']); }
  const labels = markings(t);
  if (o.label && SENSITIVE_LABEL.test(o.label)) labels.push('Purview: ' + String(o.label).slice(0, 60));
  if (labels.length) types.label = { type: 'label', name: TYPES.label, count: labels.length, masked: labels.slice(0, 3), hashes: [], validated: false };
  const n = (k) => (types[k] ? types[k].count : 0);
  const classes = o.classify === false ? [] : classify(t, { ids: n('saudi_id') + n('iqama'), ibans: n('iban'), creds: n('credential') });
  return { types, classes, labels, total: Object.values(types).reduce((a, x) => a + x.count, 0) };
}

// a file or document name: masked wherever a validated value appears in it (a name can carry an ID number)
function maskText(text) { return String(text == null ? '' : text).replace(RX.iban, (v) => (ibanValid(v) ? mask(v) : v)).replace(RX.id, (v) => (saudiIdValid(v) ? mask(v) : v)).replace(RX.card, (v) => { const d = v.replace(/\D/g, ''); return luhn(d) && cardBrand(d) ? mask(d) : v; }); }
function maskName(name) { return maskText(String(name || '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 160)); }
// a name or subject classified by its words only (payroll.xlsx, "Customer list Q3", "CONFIDENTIAL - board pack")
const NAME_CLASS = [['hr_payroll', /payroll|salar|payslip|رواتب|راتب/i], ['customer_records', /customer|client|عملاء/i], ['contract', /contract|agreement|عقد/i], ['source_code', /\.(js|ts|py|java|cs|go|sql|ps1|sh|php|rb|cpp|c|h)$|source|repo/i]];
function nameClasses(name) { return NAME_CLASS.filter(([, re]) => re.test(String(name || ''))).map(([k]) => k); }

module.exports = { scan, classify, markings, saudiIdValid, ibanValid, luhn, cardBrand, mask, maskName, maskText, makeHasher, nameClasses, TYPES, FEATURES, SENSITIVE_LABEL, MADA };
