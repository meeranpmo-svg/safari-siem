// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * Email signatures - the pure part (engine/email-signatures.js holds the routes, the store and the Exchange Online steps).
 * Nothing here reads a directory, calls Exchange or keeps state: every function is input -> output, so each rule is tested alone.
 *
 *   sanitize(html)            the SAFE SUBSET. A template is HTML an administrator (or the AI drafting helper) wrote: it is reduced to an
 *                             allow-list of tags and attributes. Dropped with their content: script, style, iframe, object, embed, form,
 *                             svg, math, template, noscript, textarea, select, button, input, link, meta, base. Other unknown tags are
 *                             dropped and their text kept. Every on* attribute is dropped; links only https / mailto / tel (or a
 *                             placeholder that becomes one); images only https (or {{logo}}); style only from a list of properties
 *                             and never url( / expression / javascript / @import / behavior. Entities are decoded before a URL is
 *                             checked (jav&#x61;script: is refused). Comments and conditional comments are removed.
 *                             -> { html, removed: [what was taken out] }
 *   render(tpl, values, o)    placeholders {{displayName}} ... filled in with HTML-ESCAPED values; {{#if field}} ... {{/if}} kept only
 *                             when the value is not empty (a line hidden when there is no mobile number); the disclaimer (plain text,
 *                             escaped) and the optional banner appended; then sanitised AGAIN (a value can never become markup or a
 *                             javascript: link - a value that does not fit its link is dropped)
 *   transportHtml(tpl, o)     the same template for an Exchange Online transport rule: placeholders become Exchange's own tokens
 *                             (%%DisplayName%%, %%Title%% ...), filled by Exchange from ITS directory at send time; conditional
 *                             blocks cannot be hidden by Exchange - they are kept (their label shows even when the value is empty)
 *   effective(user, settings) the value of each field from AD, Entra ID or both (AD first, Entra ID per field when AD is empty)
 *   assign(user, templates)   which template a user gets: the first active template (by priority) whose rule matches - department,
 *                             company, office (site), group, OU - and the default template last
 *   quality(users, settings)  the data-quality list: missing title / department / phone / Arabic name, a phone not in the international
 *                             format, AD and Entra ID differing - a list to fix in AD (AD Management, four-eyes), never edited here
 *   diff(a, b)                a line diff between two template versions
 */
const crypto = require('node:crypto');

const FIELDS = ['displayName', 'title', 'department', 'mobile', 'phone', 'email', 'office', 'company', 'nameAr', 'titleAr'];
const STATIC = ['website', 'logo'];
const PLACEHOLDERS = FIELDS.concat(STATIC);
const LABEL = { displayName: 'Display name', title: 'Job title', department: 'Department', mobile: 'Mobile', phone: 'Phone', email: 'E-mail', office: 'Office', company: 'Company', nameAr: 'Name (Arabic)', titleAr: 'Job title (Arabic)', website: 'Website', logo: 'Logo' };
// the attributes that may be read - READ ONLY, a fixed list (no password, LAPS, BitLocker or key attribute can ever be named)
const AD_ATTRS = ['displayName', 'givenName', 'sn', 'title', 'department', 'company', 'physicalDeliveryOfficeName', 'telephoneNumber', 'mobile', 'mail', 'userPrincipalName', 'streetAddress', 'l', 'co',
  ...Array.from({ length: 15 }, (_, i) => 'extensionAttribute' + (i + 1))];
const ENTRA_PROPS = ['displayName', 'givenName', 'surname', 'jobTitle', 'department', 'companyName', 'officeLocation', 'mobilePhone', 'businessPhones', 'mail', 'userPrincipalName', 'streetAddress', 'city', 'country',
  ...Array.from({ length: 15 }, (_, i) => 'extensionAttribute' + (i + 1))];
const DEFAULT_MAP = {
  displayName: { ad: 'displayName', entra: 'displayName' }, title: { ad: 'title', entra: 'jobTitle' }, department: { ad: 'department', entra: 'department' },
  mobile: { ad: 'mobile', entra: 'mobilePhone' }, phone: { ad: 'telephoneNumber', entra: 'businessPhones' }, email: { ad: 'mail', entra: 'mail' },
  office: { ad: 'physicalDeliveryOfficeName', entra: 'officeLocation' }, company: { ad: 'company', entra: 'companyName' },
  nameAr: { ad: '', entra: '' }, titleAr: { ad: '', entra: '' },
};
// Exchange Online disclaimer tokens (Microsoft documentation, "Organization-wide disclaimers ... in Exchange Online"): Exchange fills them from
// its own directory when the message is sent. nameAr / titleAr have a token only when they come from an extensionAttributeN that is synced
// to Exchange (on-premises extensionAttributeN = Exchange CustomAttributeN through Entra Connect).
const TOKENS = { displayName: '%%DisplayName%%', title: '%%Title%%', department: '%%Department%%', mobile: '%%MobileNumber%%', phone: '%%PhoneNumber%%', email: '%%Email%%', office: '%%Office%%', company: '%%Company%%' };
const RULE_TYPES = ['default', 'department', 'company', 'office', 'group', 'ou'];

// ---------------------------------------------------------------------------------------------------------------- escaping
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function decodeEntities(s) {
  return String(s).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (m, e) => {
    if (e[0] === '#') { const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return Number.isFinite(n) && n > 0 && n < 0x110000 ? String.fromCodePoint(n) : ''; }
    const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0', colon: ':', tab: '\t', newline: '\n', lpar: '(', rpar: ')', sol: '/', bsol: '\\' }[e.toLowerCase()];
    return named !== undefined ? named : m;
  });
}

// ---------------------------------------------------------------------------------------------------------------- sanitiser
const VOID = new Set(['br', 'img', 'hr']);
const TAGS = new Set(['table', 'thead', 'tbody', 'tfoot', 'tr', 'td', 'th', 'div', 'span', 'p', 'br', 'b', 'strong', 'i', 'em', 'u', 's', 'small', 'sup', 'sub', 'font', 'a', 'img', 'hr', 'ul', 'ol', 'li', 'h1', 'h2', 'h3', 'h4', 'center', 'blockquote']);
// dropped WITH everything inside them
const DROP_ALL = new Set(['script', 'style', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'form', 'svg', 'math', 'template', 'noscript', 'textarea', 'select', 'option', 'button', 'input', 'link', 'meta', 'base', 'title', 'head', 'xml', 'video', 'audio', 'canvas', 'portal']);
const COMMON = ['style', 'dir', 'lang', 'align', 'valign', 'width', 'height', 'title'];
const ATTRS = {
  table: ['cellpadding', 'cellspacing', 'border', 'bgcolor', 'role'], td: ['colspan', 'rowspan', 'bgcolor', 'nowrap'], th: ['colspan', 'rowspan', 'bgcolor'], tr: ['bgcolor'],
  font: ['color', 'face', 'size'], a: ['href'], img: ['src', 'alt', 'border'], hr: ['size', 'color', 'noshade'],
};
const CSS_PROPS = new Set(['color', 'background-color', 'background', 'font-family', 'font-size', 'font-weight', 'font-style', 'text-decoration', 'text-align', 'line-height', 'letter-spacing', 'text-transform',
  'padding', 'padding-top', 'padding-right', 'padding-bottom', 'padding-left', 'margin', 'margin-top', 'margin-right', 'margin-bottom', 'margin-left',
  'border', 'border-top', 'border-right', 'border-bottom', 'border-left', 'border-color', 'border-width', 'border-style', 'border-collapse', 'border-radius',
  'width', 'max-width', 'min-width', 'height', 'max-height', 'vertical-align', 'direction', 'unicode-bidi', 'display', 'white-space', 'mso-line-height-rule']);
const PH = /\{\{\s*([A-Za-z]+)\s*\}\}/g;
const PH_ONLY = /^\{\{\s*([A-Za-z]+)\s*\}\}$/;

function cleanStyle(v, removed) {
  const out = [];
  for (const decl of String(v).split(';')) {
    const i = decl.indexOf(':'); if (i < 0) continue;
    const p = decl.slice(0, i).trim().toLowerCase(), val = decl.slice(i + 1).trim();
    if (!CSS_PROPS.has(p)) { if (p) removed.push('style ' + p); continue; }
    if (/url\s*\(|expression|javascript|vbscript|@import|behavio(u)?r|-moz-binding|[<>\\]|\/\*/i.test(val) || val.length > 200) { removed.push('style ' + p + ' value'); continue; }
    if (p === 'background' && /[a-z-]+\s*\(/i.test(val.replace(/rgba?\(|hsla?\(/gi, ''))) { removed.push('style background value'); continue; }
    out.push(p + ':' + val);
  }
  return out.join(';');
}
// a link or an image address: https, mailto or tel only (a placeholder that will become one is allowed in the template; render checks it again)
function cleanUrl(tag, name, raw, removed) {
  const v = decodeEntities(raw).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\ufeff]/g, () => '').trim();
  const flat = v.replace(/\s+/g, '').toLowerCase();
  if (name === 'src') {
    if (PH_ONLY.test(v) && /^(logo)$/.test(PH_ONLY.exec(v)[1])) return v;
    if (/^https:\/\/[^\s"'<>]+$/i.test(v) && !/^https:\/\/[^/]*@/i.test(v)) return v;
    removed.push(tag + ' src (only https images)'); return null;
  }
  if (PH_ONLY.test(v) && PH_ONLY.exec(v)[1] === 'website') return v;
  if (/^mailto:%%Email%%$/.test(v) || /^tel:%%(MobileNumber|PhoneNumber)%%$/.test(v)) return v;   // Exchange tokens (transport rule)
  if (/^mailto:(\{\{\s*email\s*\}\}|[^\s"'<>:]+@[^\s"'<>]+)$/i.test(v)) return v;
  if (/^tel:(\{\{\s*(mobile|phone)\s*\}\}|\+?[0-9 ()-]{3,30})$/i.test(v)) return v;
  if (/^https:\/\/[^\s"'<>]+$/i.test(v) && !/^https:\/\/[^/]*@/i.test(v) && !flat.startsWith('javascript')) return v;
  removed.push(tag + ' href ' + (/^[a-z][a-z0-9+.-]*:/i.test(flat) ? flat.split(':')[0] + ':' : '(not https / mailto / tel)')); return null;
}
const ATTR_RE = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
function sanitize(input, o = {}) {
  const src = String(input == null ? '' : input).slice(0, o.max || 200000), removed = [];
  let out = '', i = 0; const stack = [];
  while (i < src.length) {
    const lt = src.indexOf('<', i);
    if (lt < 0) { out += text(src.slice(i)); break; }
    out += text(src.slice(i, lt));
    if (src.startsWith('<!--', lt)) { const e = src.indexOf('-->', lt + 4); removed.push('comment'); i = e < 0 ? src.length : e + 3; continue; }
    if (/^<!|^<\?/.test(src.slice(lt, lt + 2))) { const e = src.indexOf('>', lt); removed.push('declaration'); i = e < 0 ? src.length : e + 1; continue; }
    const m = /^<(\/?)([A-Za-z][A-Za-z0-9:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/.exec(src.slice(lt));
    if (!m) { out += '&lt;'; i = lt + 1; continue; }
    const closing = !!m[1], tag = m[2].toLowerCase(), rest = m[3];
    i = lt + m[0].length;
    if (DROP_ALL.has(tag)) {
      removed.push('<' + tag + '>');
      if (!closing && !/\/\s*$/.test(rest)) { const end = new RegExp('</\\s*' + tag + '\\s*>', 'i').exec(src.slice(i)); i = end ? i + end.index + end[0].length : src.length; }
      continue;
    }
    if (!TAGS.has(tag)) { removed.push('<' + tag + '>'); continue; }
    if (closing) {
      const k = stack.lastIndexOf(tag);
      if (k >= 0) { while (stack.length > k) out += '</' + stack.pop() + '>'; }
      continue;
    }
    const allowed = COMMON.concat(ATTRS[tag] || []), attrs = [];
    for (const a of rest.matchAll(ATTR_RE)) {
      const name = a[1].toLowerCase(), raw = a[2] !== undefined ? a[2] : a[3] !== undefined ? a[3] : a[4] !== undefined ? a[4] : '';
      if (/^on/.test(name)) { removed.push(tag + ' ' + name); continue; }
      if (!allowed.includes(name)) { removed.push(tag + ' ' + name); continue; }
      let v = decodeEntities(raw);
      if (name === 'href' || name === 'src') { v = cleanUrl(tag, name, raw, removed); if (v == null) continue; }
      else if (name === 'style') { v = cleanStyle(v, removed); if (!v) continue; }
      else if (name === 'dir') { if (!/^(rtl|ltr|auto)$/i.test(v)) { removed.push(tag + ' dir'); continue; } }
      else if (name === 'lang') { if (!/^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})?$/.test(v)) { removed.push(tag + ' lang'); continue; } }
      else if (/[<>]|javascript:|expression\s*\(/i.test(v) || v.length > 300) { removed.push(tag + ' ' + name); continue; }
      attrs.push(name + '="' + esc(v) + '"');
    }
    out += '<' + tag + (attrs.length ? ' ' + attrs.join(' ') : '') + '>';
    if (!VOID.has(tag) && !/\/\s*$/.test(rest)) stack.push(tag);
  }
  while (stack.length) out += '</' + stack.pop() + '>';
  return { html: out, removed: [...new Set(removed)] };
  // text between tags: kept as text - a stray < or > is escaped, an existing entity is kept
  function text(t) { return t.replace(/&(?!(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,10});)/gi, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
}

// ---------------------------------------------------------------------------------------------------------------- rendering
const normPhoneLink = (v) => String(v || '').replace(/[^0-9+]/g, '').slice(0, 20);
function conditionals(html, has) {
  // {{#if field}} ... {{/if}} (not nested): kept when has(field)
  // innermost first, so {{#if title}} ... {{#if department}} ... {{/if}} ... {{/if}} nests; an unmatched marker is removed
  let h = String(html), prev = null, n = 0;
  const RE = /\{\{#if\s+([A-Za-z]+)\s*\}\}((?:(?!\{\{#if)[\s\S])*?)\{\{\/if\}\}/g;
  while (h !== prev && n++ < 50) { prev = h; h = h.replace(RE, (m, f, inner) => (has(f) ? inner : '')); }
  return h.replace(/\{\{#if\s+[A-Za-z]+\s*\}\}|\{\{\/if\}\}/g, '');
}
function footer(tpl) {
  let h = '';
  if (tpl.banner && tpl.banner.image_url && /^https:\/\//i.test(tpl.banner.image_url)) {
    const img = '<img src="' + esc(tpl.banner.image_url) + '" alt="' + esc(tpl.banner.alt || '') + '" style="max-width:600px;border:0">';
    h += '<div style="margin-top:8px">' + (tpl.banner.link && /^https:\/\//i.test(tpl.banner.link) ? '<a href="' + esc(tpl.banner.link) + '">' + img + '</a>' : img) + '</div>';
  }
  if (tpl.disclaimer) h += '<div style="margin-top:10px;font-size:10px;color:#888888;line-height:1.35">' + esc(tpl.disclaimer).replace(/\n/g, '<br>') + '</div>';
  return h;
}
// values: { field: text } for one person; o.website / o.logo: the static values (settings). Values are ESCAPED; then the whole is sanitised again.
function render(tpl, values, o = {}) {
  const v = Object.assign({}, values || {}, { website: o.website || '', logo: o.logo || '' });
  const has = (f) => String(v[f] == null ? '' : v[f]).trim() !== '';
  const base = sanitize(tpl.html || '').html;
  let h = conditionals(base, has);
  // inside an attribute the value is escaped for the attribute; tel: gets digits only
  h = h.replace(/(href|src)="([^"]*)"/g, (m, a, val) => a + '="' + val.replace(/tel:\{\{\s*(mobile|phone)\s*\}\}/g, (x, f) => 'tel:' + normPhoneLink(v[f])).replace(PH, (x, f) => (PLACEHOLDERS.includes(f) ? esc(String(v[f] || '').trim()) : '')) + '"');
  h = h.replace(PH, (m, f) => (PLACEHOLDERS.includes(f) ? esc(String(v[f] == null ? '' : v[f]).trim()) : (o.preview ? '' : '')));
  h += footer(tpl);
  const s = sanitize(h);
  return { html: s.html, removed: s.removed, size: Buffer.byteLength(s.html, 'utf8'), hash: hash(s.html) };
}
// the template with labels in place of values: the preview when no person is chosen (never invented data)
function renderLabels(tpl, o = {}) {
  const v = {}; for (const f of FIELDS) v[f] = '[' + LABEL[f] + ']';
  return render(tpl, v, { website: o.website || '', logo: o.logo || '' });
}
// for a transport rule: Exchange's tokens; fields with no token (Arabic name without a synced attribute) are removed with a warning
function transportHtml(tpl, o = {}) {
  const map = Object.assign({}, TOKENS), warnings = [];
  for (const f of ['nameAr', 'titleAr']) { const a = o.mapping && o.mapping[f] && o.mapping[f].ad; const m = /^extensionAttribute(\d{1,2})$/.exec(a || ''); if (m && +m[1] >= 1 && +m[1] <= 15) map[f] = '%%CustomAttribute' + m[1] + '%%'; }
  const base = sanitize(tpl.html || '').html;
  const used = new Set([...String(base).matchAll(PH)].map((x) => x[1]));
  for (const f of used) if (FIELDS.includes(f) && !map[f]) warnings.push('{{' + f + '}} has no Exchange token (map it to an extensionAttribute that is synced to Exchange) - it is left out of the transport rule');
  if (/\{\{#if/.test(base)) warnings.push('Exchange cannot hide a line when a value is empty: in the transport rule every conditional line is shown, with its label');
  let h = conditionals(base, () => true);
  h = h.replace(/(href|src)="([^"]*)"/g, (m, a, val) => a + '="' + val.replace(/tel:\{\{\s*(mobile|phone)\s*\}\}/g, (x, f) => 'tel:' + map[f]).replace(PH, (x, f) => (f === 'website' ? esc(o.website || '') : f === 'logo' ? esc(o.logo || '') : map[f] || '')) + '"');
  h = h.replace(PH, (m, f) => (f === 'website' ? esc(o.website || '') : f === 'logo' ? esc(o.logo || '') : map[f] || ''));
  h += footer(tpl);
  const s = sanitize(h);
  if (/src=""/.test(s.html) || (used.has('logo') && !o.logo)) warnings.push('no hosted logo address is set - the logo is left out');
  return { html: s.html, size: s.html.length, warnings, hash: hash(s.html) };
}
const hash = (s) => crypto.createHash('sha256').update(String(s)).digest('hex').slice(0, 32);
// what Exchange gives back may differ in whitespace and quoting; compare the content
const normHtml = (s) => String(s || '').replace(/\r/g, '').replace(/>\s+</g, '><').replace(/\s+/g, ' ').replace(/'/g, '"').trim().toLowerCase();

// ---------------------------------------------------------------------------------------------------------------- directory values
const clean = (v, n) => String(v == null ? '' : Array.isArray(v) ? (v.find((x) => String(x || '').trim()) || '') : v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n || 256);
function effective(u, settings) {
  const src = (settings && settings.source) || 'both', map = Object.assign({}, DEFAULT_MAP, (settings && settings.mapping) || {}), out = {}, from = {};
  for (const f of FIELDS) {
    const m = map[f] || {}, a = u.ad && m.ad ? clean(u.ad[m.ad]) : '', e = u.entra && m.entra ? clean(u.entra[m.entra]) : '';
    if (src === 'ad') { out[f] = a; from[f] = a ? 'ad' : ''; }
    else if (src === 'entra') { out[f] = e; from[f] = e ? 'entra' : ''; }
    else { out[f] = a || e; from[f] = a ? 'ad' : e ? 'entra' : ''; }
  }
  return { values: out, from };
}
const PHONE = { e164: /^\+[1-9]\d{7,14}$/, any: /^.+$/ };
const phoneOk = (v, fmt) => { const s = String(v || '').replace(/[\s().-]/g, ''); return !s || (PHONE[fmt] || PHONE.e164).test(s); };
function quality(users, settings) {
  const fmt = (settings && settings.phone_format) || 'e164', map = Object.assign({}, DEFAULT_MAP, (settings && settings.mapping) || {}), rows = [];
  const counts = { users: 0, missing_title: 0, missing_department: 0, missing_phone: 0, missing_name_ar: 0, bad_phone: 0, mismatches: 0, with_issue: 0 };
  for (const u of users) {
    if (u.enabled === false) continue;
    counts.users++;
    const { values } = effective(u, settings), issues = [];
    if (!values.title) { issues.push({ kind: 'missing', field: 'title' }); counts.missing_title++; }
    if (!values.department) { issues.push({ kind: 'missing', field: 'department' }); counts.missing_department++; }
    if (!values.phone && !values.mobile) { issues.push({ kind: 'missing', field: 'phone' }); counts.missing_phone++; }
    if ((map.nameAr.ad || map.nameAr.entra) && !values.nameAr) { issues.push({ kind: 'missing', field: 'nameAr' }); counts.missing_name_ar++; }
    const badP = ['phone', 'mobile'].filter((f) => values[f] && !phoneOk(values[f], fmt));
    if (badP.length) { for (const f of badP) issues.push({ kind: 'format', field: f, value: values[f] }); counts.bad_phone++; }
    if (u.ad && u.entra) {
      let mm = 0;
      for (const f of FIELDS) {
        const m = map[f] || {}; if (!m.ad || !m.entra) continue;
        const a = clean(u.ad[m.ad]), e = clean(u.entra[m.entra]);
        if (a && e && a.replace(/\s+/g, ' ').toLowerCase() !== e.replace(/\s+/g, ' ').toLowerCase()) { issues.push({ kind: 'mismatch', field: f, ad: a, entra: e }); mm++; }
      }
      if (mm) counts.mismatches++;
    }
    if (issues.length) { counts.with_issue++; rows.push({ key: u.key, sam: u.sam || '', name: values.displayName || u.key, issues }); }
  }
  return { counts, rows };
}

// ---------------------------------------------------------------------------------------------------------------- assignment
const lc = (s) => String(s || '').trim().toLowerCase();
function ruleMatches(r, u, values) {
  const v = lc(r.value);
  switch (r.type) {
    case 'default': return true;
    case 'department': return !!v && lc(values.department) === v;
    case 'company': return !!v && lc(values.company) === v;
    case 'office': return !!v && lc(values.office) === v;
    case 'group': return !!v && (u.groups || []).some((g) => lc(g) === v || lc(g).startsWith('cn=' + v + ','));
    case 'ou': return !!v && lc(u.dn).endsWith(',' + v);
    default: return false;
  }
}
// the first active template (priority order) with a matching specific rule; the default templates after every specific one
function assign(u, templates, settings) {
  const values = effective(u, settings).values;
  const act = templates.filter((t) => t.active && t.approved_v).sort((a, b) => (a.priority || 100) - (b.priority || 100) || String(a.id).localeCompare(String(b.id)));
  for (const t of act) if ((t.rules || []).some((r) => r.type !== 'default' && ruleMatches(r, u, values))) return t;
  for (const t of act) if ((t.rules || []).some((r) => r.type === 'default')) return t;
  return null;
}

// ---------------------------------------------------------------------------------------------------------------- diff
function diff(a, b) {
  const split = (s) => String(s || '').replace(/></g, '>\n<').split('\n').map((x) => x.trimEnd()).filter((x) => x.length).slice(0, 2000);
  const A = split(a), B = split(b), n = A.length, m = B.length;
  const L = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = A[i] === B[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out = []; let i = 0, j = 0;
  while (i < n && j < m) { if (A[i] === B[j]) { out.push({ op: ' ', t: A[i] }); i++; j++; } else if (L[i + 1][j] >= L[i][j + 1]) out.push({ op: '-', t: A[i++] }); else out.push({ op: '+', t: B[j++] }); }
  while (i < n) out.push({ op: '-', t: A[i++] }); while (j < m) out.push({ op: '+', t: B[j++] });
  return { lines: out, added: out.filter((x) => x.op === '+').length, removed: out.filter((x) => x.op === '-').length };
}

// the starting template a new one is created from: placeholders only, the brand colours - no person's data
function starter(brand) {
  const c = (brand && brand.colors) || {}, p = /^#[0-9a-fA-F]{6}$/.test(c.primary || '') ? c.primary : '#01579B', ink = /^#[0-9a-fA-F]{6}$/.test(c.ink || '') ? c.ink : '#333333', mu = /^#[0-9a-fA-F]{6}$/.test(c.muted || '') ? c.muted : '#888888';
  return '<table cellpadding="0" cellspacing="0" border="0" style="font-family:Arial,sans-serif;font-size:13px;color:' + ink + '"><tr>'
    + '<td style="padding-right:12px;vertical-align:top">{{#if logo}}<img src="{{logo}}" alt="logo" width="96" style="border:0">{{/if}}</td>'
    + '<td style="border-left:2px solid ' + p + ';padding-left:12px;vertical-align:top">'
    + '<div style="font-size:15px;font-weight:bold;color:' + p + '">{{displayName}}</div>'
    + '{{#if title}}<div>{{title}}{{#if department}} | {{department}}{{/if}}</div>{{/if}}'
    + '{{#if mobile}}<div>Mobile: <a href="tel:{{mobile}}" style="color:' + ink + '">{{mobile}}</a></div>{{/if}}'
    + '{{#if phone}}<div>Phone: <a href="tel:{{phone}}" style="color:' + ink + '">{{phone}}</a></div>{{/if}}'
    + '<div><a href="mailto:{{email}}" style="color:' + p + '">{{email}}</a>{{#if website}} | <a href="{{website}}" style="color:' + p + '">{{website}}</a>{{/if}}</div>'
    + '{{#if office}}<div style="color:' + mu + '">{{office}}</div>{{/if}}'
    + '</td></tr></table>'
    + '{{#if nameAr}}<div dir="rtl" lang="ar" style="font-family:Tahoma,Arial,sans-serif;font-size:13px;color:' + ink + ';margin-top:6px;text-align:right">'
    + '<div style="font-weight:bold;color:' + p + '">{{nameAr}}</div>{{#if titleAr}}<div>{{titleAr}}</div>{{/if}}</div>{{/if}}';
}

module.exports = { FIELDS, STATIC, PLACEHOLDERS, LABEL, AD_ATTRS, ENTRA_PROPS, DEFAULT_MAP, TOKENS, RULE_TYPES, TAGS, esc, decodeEntities, sanitize, render, renderLabels, transportHtml,
  effective, quality, phoneOk, assign, ruleMatches, diff, hash, normHtml, starter, clean };
