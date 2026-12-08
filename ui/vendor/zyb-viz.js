// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* zyb-viz.js - the shared visual kit of the dashboards: dependency-free SVG / HTML, themed from CSS tokens (--zv-*: dark by default,
 * light under html[data-zyb-theme="light"] or html.org-light), accessible (role="img" or a labelled group, <title> / <desc>, a data
 * table for screen readers with a "Table" toggle, keyboard focus on every interactive mark), RTL-aware (category axes, labels and
 * legends mirror; time axes stay left to right), responsive (re-drawn on resize), with print styles. Docs: docs/VIZ-KIT.md.
 *
 *   zybViz.kpi(el, {label, value, unit, sub, tone, delta:{prev, period, goodWhen}, spark:[..], notRead, href})
 *   zybViz.spark(el, values, {label, tone, height})
 *   zybViz.gauge(el, {value, max, label, sub, bands:[{to, tone}], unit})
 *   zybViz.bullet(el, [{label, value, target, max, unit, tone}])
 *   zybViz.bars(el, {categories, series:[{name, values, tone}], stacked, horizontal, unit, onSelect(i, s)})
 *   zybViz.ranked(el, {items:[{label, value, tone}], max, unit, onSelect(i)})
 *   zybViz.donut(el, {items:[{label, value, tone}], centre, centreLabel, unit, onSelect(i)})
 *   zybViz.timeseries(el, {series:[{name, points:[{t, v}] | values}], labels, anomaly, forecast, annotations:[{t|i, label}], unit, step})
 *   zybViz.heatmap(el, {kind:'week' | 'calendar', points:[{t, v}] | matrix, unit})
 *   zybViz.treemap(el, {items:[{label, value, tone}], unit, onSelect(i)})
 *   zybViz.multiples(el, {items:[{name, values | points, unit, tone, href}], shared})
 *   zybViz.matrix(el, {checks:[{id, label}], rows:[{label, href, cells:{id:{state, text}}}]})
 *   zybViz.funnel(el, {stages:[{label, value}], unit})
 *   zybViz.empty(el, text, {notRead, title})        an empty / "not read" state that says what to connect
 * Every chart takes {title, desc} for its accessible name. Data reaches the page through textContent only: no innerHTML from data.
 * Colour by job: series slots (fixed order, never cycled past 8), status tones ok / warn / serious / bad (always with an icon or word),
 * one-hue sequential ramp for heatmaps. Anomaly band and forecast cone come from vendor/zyb-insights.js when it is loaded. */
(function () {
  'use strict';
  if (window.zybViz) return;
  var NS = 'http://www.w3.org/2000/svg', D = document, uid = 0, REG = new WeakMap();
  var SLOTS = 8, TONES = { ok: 'good', good: 'good', warn: 'warn', serious: 'serious', bad: 'crit', crit: 'crit', critical: 'crit', info: 's1', mute: 'mute', '': 's1' };
  var TONEWORD = { good: 'OK', warn: 'Watch', serious: 'Serious', crit: 'Act', s1: '', mute: 'Not read' }, TONEICON = { good: '✓', warn: '!', serious: '▲', crit: '✕', s1: '', mute: '–' };
  var PAGE = /^[a-z0-9-]+\.html([?#][A-Za-z0-9=%._~()!*:&'-]*)?$/i;

  // ---- tokens and styles (validated palette: docs/VIZ-KIT.md; dark steps checked against #13151b, light against #ffffff) ----
  var CSS = '.zv{--zv-ink:#e7eaf0;--zv-ink2:#9aa3b2;--zv-grid:rgba(255,255,255,.08);--zv-axis:#474d5a;--zv-surface:#13151b;--zv-wash:rgba(127,140,160,.08);--zv-tip:#1c2029;--zv-tipline:rgba(255,255,255,.14);'
    + '--zv-s1:#4f9bd8;--zv-s2:#e76624;--zv-s3:#00a888;--zv-s4:#d28e05;--zv-s5:#e24d8b;--zv-s6:#0aac23;--zv-s7:#9887ef;--zv-s8:#eb6263;'
    + '--zv-good:#0aac23;--zv-warn:#fbb315;--zv-serious:#f18a59;--zv-crit:#dc3c3d;--zv-mute:#6b7280;--zv-focus:var(--org-accent,#36678F);--zv-up:#53c556;--zv-down:#ff7b72;'
    + 'position:relative;margin:0;min-width:0;color:var(--zv-ink);font:12px/1.4 Inter,"Segoe UI",system-ui,sans-serif}'
    + 'html[data-zyb-theme="light"] .zv,html.org-light .zv,.zv.zv-light{--zv-ink:#191919;--zv-ink2:#5c6370;--zv-grid:#e7e7e7;--zv-axis:#c2c2c2;--zv-surface:#ffffff;--zv-wash:rgba(11,11,11,.04);--zv-tip:#ffffff;--zv-tipline:rgba(11,11,11,.14);'
    + '--zv-s1:#01579B;--zv-s2:#f47230;--zv-s3:#00b894;--zv-s4:#f2a600;--zv-s5:#ee7fac;--zv-s6:#008a17;--zv-s7:#6a4ce2;--zv-s8:#ec4647;--zv-mute:#9ca3af;--zv-up:#006c10;--zv-down:#b42318}'
    + '.zv svg{display:block;max-width:100%;overflow:visible}.zv text{fill:var(--zv-ink2);font:11px Inter,"Segoe UI",system-ui,sans-serif;font-variant-numeric:tabular-nums}.zv text.zv-strong{fill:var(--zv-ink);font-weight:700}'
    + '.zv .zv-grid{stroke:var(--zv-grid);stroke-width:1;shape-rendering:crispEdges}.zv .zv-axis{stroke:var(--zv-axis);stroke-width:1;shape-rendering:crispEdges}'
    + '.zv [tabindex]{outline:none}.zv [tabindex]:focus-visible{outline:2px solid var(--zv-focus);outline-offset:2px}.zv .zv-mark:focus-visible,.zv .zv-mark.zv-on{stroke:var(--zv-ink);stroke-width:2}'
    + '.zv-tip{position:absolute;z-index:5;pointer-events:none;background:var(--zv-tip);color:var(--zv-ink);border:1px solid var(--zv-tipline);border-radius:8px;padding:6px 8px;box-shadow:0 6px 18px rgba(0,0,0,.25);font-size:12px;max-width:260px;white-space:normal}'
    + '.zv-tip .zv-tt{color:var(--zv-ink2);margin-bottom:2px}.zv-tip .zv-tr{display:flex;gap:6px;align-items:center}.zv-tip .zv-tr b{font-weight:700}.zv-tip .zv-tr i{display:inline-block;width:12px;height:2px;border-radius:1px}'
    + '.zv-legend{display:flex;flex-wrap:wrap;gap:4px 12px;list-style:none;margin:6px 0 0;padding:0;color:var(--zv-ink2);font-size:11.5px}.zv-legend li{display:inline-flex;gap:5px;align-items:center}.zv-legend i{display:inline-block;width:10px;height:10px;border-radius:3px}.zv-legend i.zv-line{height:2px;width:14px;border-radius:1px}'
    + '.zv-legend li b{color:var(--zv-ink);font-weight:600}'
    + '.zv-sr{position:absolute!important;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap}'
    + '.zv.zv-table-on .zv-sr{position:static!important;width:auto;height:auto;overflow:visible;clip:auto;clip-path:none;white-space:normal;margin-top:6px}'
    + '.zv table.zv-sr{border-collapse:collapse;font-size:11.5px}.zv table.zv-sr th,.zv table.zv-sr td{padding:2px 8px;border-bottom:1px solid var(--zv-grid);text-align:start;font-variant-numeric:tabular-nums}.zv table.zv-sr caption{text-align:start;color:var(--zv-ink2)}'
    + '.zv-tb{position:absolute;top:0;inset-inline-end:0;z-index:2;background:transparent;border:1px solid var(--zv-tipline);color:var(--zv-ink2);border-radius:6px;font:600 10.5px Inter,system-ui,sans-serif;padding:1px 6px;cursor:pointer;opacity:.75}.zv-tb:hover,.zv-tb:focus-visible{opacity:1}'
    + '.zv-empty{color:var(--zv-ink2);border:1px dashed var(--zv-tipline);border-radius:9px;padding:10px 12px;font-size:12.5px}.zv-empty b{display:block;color:var(--zv-ink);font-size:12px;margin-bottom:2px}'
    + '.zv-kpi{display:block;text-decoration:none;color:inherit;background:var(--zv-wash);border:1px solid var(--zv-tipline);border-inline-start:3px solid var(--zv-tone,var(--zv-tipline));border-radius:10px;padding:9px 11px;min-width:0}'
    + 'a.zv-kpi:hover{border-color:var(--zv-focus)}.zv-kpi .zv-kl{font-size:10.5px;letter-spacing:.05em;text-transform:uppercase;color:var(--zv-ink2);display:flex;gap:6px;align-items:center}'
    + '.zv-kpi .zv-kv{font-size:24px;font-weight:700;line-height:1.15;color:var(--zv-ink);overflow-wrap:anywhere}.zv-kpi .zv-kv small{font-size:13px;font-weight:600;color:var(--zv-ink2);margin-inline-start:3px}.zv-kpi.zv-nr .zv-kv{font-size:15px;color:var(--zv-ink2)}'
    + '.zv-kpi .zv-kd{font-size:11.5px;font-weight:600;display:inline-flex;gap:3px;align-items:center}.zv-kpi .zv-kd.up{color:var(--zv-up)}.zv-kpi .zv-kd.down{color:var(--zv-down)}.zv-kpi .zv-kd.flat{color:var(--zv-ink2)}'
    + '.zv-kpi .zv-ks{font-size:11.5px;color:var(--zv-ink2)}.zv-kpi .zv-kt{font-size:10px;font-weight:700;border-radius:8px;padding:0 6px;background:var(--zv-wash);color:var(--zv-ink)}.zv-kpi .zv-kt i{font-style:normal;color:var(--zv-tone)}'
    + '.zv-mx{border-collapse:separate;border-spacing:2px;font-size:12px;width:100%}.zv-mx th{font-weight:500;color:var(--zv-ink2);text-align:start;padding:3px 6px;white-space:nowrap}.zv-mx td{text-align:center;padding:3px 4px;border-radius:5px;background:var(--zv-wash)}'
    + '.zv-mx td i{font-style:normal;font-weight:800}.zv-mx td.good i{color:var(--zv-good)}.zv-mx td.warn i{color:var(--zv-warn)}.zv-mx td.serious i{color:var(--zv-serious)}.zv-mx td.crit i{color:var(--zv-crit)}.zv-mx td.mute i{color:var(--zv-mute)}'
    + '.zv-mx th a{color:inherit}.zv-wrap{overflow-x:auto}.zv[data-zv="bullet"]{padding-top:18px}'
    + '.zv-fn{display:grid;gap:6px}.zv-fn .zv-fr{display:grid;grid-template-columns:minmax(90px,32%) 1fr auto;gap:8px;align-items:center}.zv-fn .zv-ftr{height:14px;border-radius:4px;background:var(--zv-wash)}.zv-fn .zv-ftr i{display:block;height:100%;border-radius:4px;background:var(--zv-s1)}'
    + '.zv-fn .zv-fv{font-variant-numeric:tabular-nums;color:var(--zv-ink)}.zv-fn .zv-fc{color:var(--zv-ink2);font-size:11px}'
    + '.zv-gauge{text-align:center}.zv-gauge svg{margin:0 auto}.zv-sm{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px}.zv-sm>*{display:block;border:1px solid var(--zv-tipline);border-radius:9px;padding:6px 8px;min-width:0;overflow:hidden}.zv-sm .zv-smn{font-size:11px;color:var(--zv-ink2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}'
    + '.zv-sm .zv-smv{font-size:15px;font-weight:700;color:var(--zv-ink)}.zv-sm a{color:inherit;text-decoration:none}'
    + '@media print{.zv-tip,.zv-tb{display:none!important}.zv{break-inside:avoid;-webkit-print-color-adjust:exact;print-color-adjust:exact}}'
    + '@media (forced-colors:active){.zv .zv-mark{stroke:CanvasText;stroke-width:1}.zv-legend i{forced-color-adjust:none}}'
    + '@media (prefers-reduced-motion:reduce){.zv *{transition:none!important;animation:none!important}}';
  function ensureCss() { if (D.getElementById('zv-css')) return; var st = D.createElement('style'); st.id = 'zv-css'; st.textContent = CSS; (D.head || D.documentElement).appendChild(st); }

  // ---- small helpers ----
  function fin(v) { return typeof v === 'number' && isFinite(v); }
  function num(v) { return fin(v) ? v : typeof v === 'string' && v.trim() !== '' && isFinite(+v) ? +v : null; }
  function E(tag, cls, text, parent) { var e = D.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = String(text); if (parent) parent.appendChild(e); return e; }
  function S(tag, a, parent) { var e = D.createElementNS(NS, tag); for (var k in a) if (a[k] != null) e.setAttribute(k, String(a[k])); if (parent) parent.appendChild(e); return e; }
  function T(text, a, parent) { var e = S('text', a, parent); e.textContent = String(text == null ? '' : text); return e; }
  function col(tok) { return 'var(--zv-' + tok + ')'; }
  function slot(i) { return col('s' + ((i % SLOTS) + 1)); }
  function tone(t) { return TONES[t == null ? '' : t] || 's1'; }
  function fmt(v, o) {
    o = o || {}; if (!fin(v)) return o.na || 'not read';
    var a = Math.abs(v), s;
    if (o.compact !== false && a >= 1e9) s = (v / 1e9).toFixed(1) + 'B'; else if (o.compact !== false && a >= 1e6) s = (v / 1e6).toFixed(1) + 'M'; else if (o.compact !== false && a >= 1e4) s = (v / 1e3).toFixed(1) + 'K';
    else s = v.toLocaleString('en-US', { maximumFractionDigits: o.dp != null ? o.dp : a >= 100 ? 0 : 1 });
    s = s.replace(/\.0([KMB])$/, '$1');
    return o.unit === '%' ? s + '%' : o.unit ? s + ' ' + o.unit : s;
  }
  function ticks(lo, hi, n) {
    if (!(hi > lo)) hi = lo + 1; var span = hi - lo, raw = span / (n || 4), st = Math.pow(10, Math.floor(Math.log10(raw))), e = raw / st;
    st *= e >= 7.5 ? 10 : e >= 3.5 ? 5 : e >= 1.5 ? 2 : 1;
    var out = []; for (var v = Math.floor(lo / st) * st; v <= Math.ceil(hi / st) * st + st / 2; v += st) out.push(+v.toFixed(10)); return out;
  }
  function tms(t) { if (fin(t)) return t; if (t instanceof Date) return t.getTime(); if (typeof t === 'string' && /^\d{4}-\d{2}-\d{2}/.test(t)) { var x = Date.parse(t.length === 10 ? t + 'T00:00:00Z' : t); return isNaN(x) ? null : x; } return null; }
  var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  function dlab(t, hours) { var d = new Date(t); return hours ? String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0') : d.getDate() + ' ' + MON[d.getMonth()]; }
  function clip(s, n) { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, Math.max(1, n - 1)) + '…' : s; }
  function isRtl(el) { try { return getComputedStyle(el).direction === 'rtl'; } catch (e) { return false; /* not in the document yet: left to right */ } }
  function width(el, dflt) { var w = el.clientWidth || (el.getBoundingClientRect ? el.getBoundingClientRect().width : 0); return Math.max(120, Math.round(w || dflt || 480)); }
  function safeHref(h) { return typeof h === 'string' && PAGE.test(h) ? h : null; }

  // ---- frame: figure + accessible svg + tooltip + table ----
  function frame(el, kind, o) {
    ensureCss(); el.textContent = '';
    var fig = E('figure', 'zv zv-' + kind, null, el); fig.setAttribute('data-zv', kind);
    if (o && o.light) fig.classList.add('zv-light');
    return fig;
  }
  function svgIn(fig, w, h, o, interactive) {
    var id = 'zv' + (++uid), svg = S('svg', { viewBox: '0 0 ' + w + ' ' + h, width: w, height: h, role: interactive ? 'group' : 'img', 'aria-labelledby': id + 't ' + id + 'd', focusable: 'false', preserveAspectRatio: 'xMinYMin meet' }, fig);
    if (interactive) svg.setAttribute('aria-roledescription', 'chart');
    S('title', { id: id + 't' }, svg).textContent = (o && o.title) || 'Chart';
    S('desc', { id: id + 'd' }, svg).textContent = (o && o.desc) || '';
    svg.style.direction = 'ltr';
    return svg;
  }
  function setDesc(svg, text) { var d = svg.querySelector('desc'); if (d && !d.textContent) d.textContent = text; }
  function table(fig, caption, head, rows, toggle) {
    var t = E('table', 'zv-sr', null, null); E('caption', null, caption, t);
    var tr = E('tr', null, null, E('thead', null, null, t)); head.forEach(function (h) { E('th', null, h, tr).setAttribute('scope', 'col'); });
    var tb = E('tbody', null, null, t); rows.forEach(function (r) { var x = E('tr', null, null, tb); r.forEach(function (c, i) { E(i ? 'td' : 'th', null, c, x); if (!i) x.lastChild.setAttribute('scope', 'row'); }); });
    fig.appendChild(t);
    if (toggle !== false) {
      var b = E('button', 'zv-tb', 'Table', null); b.type = 'button'; b.setAttribute('aria-pressed', 'false'); b.setAttribute('aria-label', 'Show the data as a table');
      b.addEventListener('click', function () { var on = fig.classList.toggle('zv-table-on'); b.setAttribute('aria-pressed', String(on)); b.textContent = on ? 'Chart' : 'Table'; });
      fig.insertBefore(b, fig.firstChild);
    }
    return t;
  }
  function legend(fig, items) {
    var ul = E('ul', 'zv-legend', null, fig);
    items.forEach(function (it) { var li = E('li', null, null, ul), k = E('i', it.line ? 'zv-line' : null, null, li); k.style.background = it.color; k.setAttribute('aria-hidden', 'true'); E('span', null, it.label, li); if (it.value != null) E('b', null, it.value, li); });
    return ul;
  }
  // the tooltip: one per figure, filled with textContent only
  function tip(fig) { var t = fig.querySelector(':scope>.zv-tip'); if (!t) { t = E('div', 'zv-tip', null, fig); t.setAttribute('aria-hidden', 'true'); t.hidden = true; } return t; }
  function showTip(fig, x, y, title, rows) {
    var t = tip(fig); t.textContent = ''; if (title) E('div', 'zv-tt', title, t);
    rows.forEach(function (r) { var d = E('div', 'zv-tr', null, t); if (r.color) { var k = E('i', null, null, d); k.style.background = r.color; } E('b', null, r.v, d); if (r.l) E('span', null, r.l, d); });
    t.hidden = false; var fw = fig.clientWidth || 300, tw = t.offsetWidth || 160, th = t.offsetHeight || 40;
    t.style.left = Math.max(0, Math.min(fw - tw, x + 12)) + 'px'; t.style.top = Math.max(0, y - th - 8) + 'px';
  }
  function hideTip(fig) { var t = fig.querySelector(':scope>.zv-tip'); if (t) t.hidden = true; }
  function local(fig, ev) { var r = fig.getBoundingClientRect(); return { x: ev.clientX - r.left, y: ev.clientY - r.top }; }
  function markPos(fig, m) { var a = fig.getBoundingClientRect(), b = m.getBoundingClientRect(); return { x: b.left - a.left + b.width / 2, y: b.top - a.top }; }
  // a mark with hover, focus, keyboard and click; info() → {title, rows}
  function bindMark(fig, m, label, info, onSelect) {
    m.classList.add('zv-mark'); m.setAttribute('tabindex', '0'); m.setAttribute('role', onSelect ? 'button' : 'img'); m.setAttribute('aria-label', label);
    var on = function (p) { var i = info(); showTip(fig, p.x, p.y, i.title, i.rows); m.classList.add('zv-on'); };
    var off = function () { hideTip(fig); m.classList.remove('zv-on'); };
    m.addEventListener('pointerenter', function (ev) { on(local(fig, ev)); }); m.addEventListener('pointermove', function (ev) { on(local(fig, ev)); }); m.addEventListener('pointerleave', off);
    m.addEventListener('focus', function () { on(markPos(fig, m)); }); m.addEventListener('blur', off);
    if (onSelect) { m.style.cursor = 'pointer'; m.addEventListener('click', onSelect); m.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(); } }); }
  }
  // re-draw on resize (width changes of 16 px or more), once per frame
  function track(el, draw) {
    var st = REG.get(el); if (!st) { st = { w: width(el), draw: draw }; REG.set(el, st);
      if (typeof ResizeObserver === 'function') { st.ro = new ResizeObserver(function () { var w = width(el); if (Math.abs(w - st.w) < 16) return; st.w = w; if (st.raf) cancelAnimationFrame(st.raf); st.raf = requestAnimationFrame(function () { st.raf = 0; st.draw(); }); }); st.ro.observe(el); } }
    st.draw = draw; st.w = width(el);
  }
  // a bar with a 4 px rounded data end and a square base
  function barPath(x, y, w, h, end) {
    var r = Math.min(4, (end === 'top' || end === 'bottom' ? w : h) / 2, (end === 'top' || end === 'bottom' ? h : w));
    if (!(w > 0 && h > 0)) return '';
    if (r <= 0) return 'M' + x + ',' + y + 'h' + w + 'v' + h + 'h' + -w + 'Z';
    if (end === 'top') return 'M' + x + ',' + (y + h) + 'V' + (y + r) + 'Q' + x + ',' + y + ' ' + (x + r) + ',' + y + 'H' + (x + w - r) + 'Q' + (x + w) + ',' + y + ' ' + (x + w) + ',' + (y + r) + 'V' + (y + h) + 'Z';
    if (end === 'right') return 'M' + x + ',' + y + 'H' + (x + w - r) + 'Q' + (x + w) + ',' + y + ' ' + (x + w) + ',' + (y + r) + 'V' + (y + h - r) + 'Q' + (x + w) + ',' + (y + h) + ' ' + (x + w - r) + ',' + (y + h) + 'H' + x + 'Z';
    if (end === 'left') return 'M' + (x + w) + ',' + y + 'H' + (x + r) + 'Q' + x + ',' + y + ' ' + x + ',' + (y + r) + 'V' + (y + h - r) + 'Q' + x + ',' + (y + h) + ' ' + (x + r) + ',' + (y + h) + 'H' + (x + w) + 'Z';
    return 'M' + x + ',' + y + 'h' + w + 'v' + h + 'h' + -w + 'Z';
  }

  // ---- empty / not read ----
  function empty(el, text, o) {
    o = o || {}; var fig = frame(el, 'empty', o), b = E('div', 'zv-empty', null, fig); b.setAttribute('role', 'note');
    if (o.title) E('b', null, o.title, b); E('span', null, text || 'Nothing to show yet.', b);
    fig.setAttribute('data-state', o.notRead ? 'not-read' : 'empty'); return fig;
  }

  // ---- sparkline ----
  function spark(el, values, o) {
    o = o || {}; var V = (values || []).map(num), pts = V.map(function (v, i) { return v == null ? null : [i, v]; }).filter(Boolean);
    var fig = frame(el, 'spark', o);
    if (pts.length < 2) { E('span', 'zv-sr', (o.label || 'Trend') + ': not enough points', fig); fig.setAttribute('data-state', 'empty'); return fig; }
    var draw = function () {
      fig.textContent = ''; var w = o.width || Math.min(width(el, 120), 400), h = o.height || 28, lo = Math.min.apply(null, pts.map(function (p) { return p[1]; })), hi = Math.max.apply(null, pts.map(function (p) { return p[1]; }));
      if (hi === lo) { hi += 1; lo -= 1; }
      var X = function (i) { return 2 + i / (V.length - 1) * (w - 6); }, Y = function (v) { return h - 3 - (v - lo) / (hi - lo) * (h - 6); };
      var first = pts[0][1], last = pts[pts.length - 1][1];
      var svg = svgIn(fig, w, h, { title: (o.label || 'Trend') + ' sparkline', desc: (o.label || 'Trend') + ': ' + V.length + ' points, from ' + fmt(first, o) + ' to ' + fmt(last, o) + ', low ' + fmt(lo, o) + ', high ' + fmt(hi, o) + '.' });
      var d = '', pen = false; V.forEach(function (v, i) { if (v == null) { pen = false; return; } d += (pen ? 'L' : 'M') + X(i).toFixed(1) + ',' + Y(v).toFixed(1); pen = true; });
      S('path', { d: d, fill: 'none', stroke: col('ink2'), 'stroke-width': 1.5, 'stroke-linejoin': 'round', 'stroke-linecap': 'round', opacity: 0.8 }, svg);
      var lp = pts[pts.length - 1]; S('circle', { cx: X(lp[0]), cy: Y(lp[1]), r: 3, fill: col(o.tone ? tone(o.tone) : 's1'), stroke: col('surface'), 'stroke-width': 1.5 }, svg);
    };
    draw(); if (!o.width) track(el, draw); return fig;
  }

  // ---- KPI tile ----
  function kpi(el, o) {
    o = o || {}; ensureCss(); el.textContent = '';
    var href = safeHref(o.href), t = tone(o.tone), nr = o.notRead || (o.value == null && o.notRead !== false);
    var box = E(href ? 'a' : 'div', 'zv zv-kpi' + (nr ? ' zv-nr' : ''), null, el); if (href) box.href = href;
    box.setAttribute('data-zv', 'kpi'); if (o.tone) { box.style.setProperty('--zv-tone', col(t)); box.setAttribute('data-tone', t); }
    var l = E('div', 'zv-kl', null, box); E('span', null, o.label || '', l);
    if (o.tone && TONEWORD[t]) { var tw = E('span', 'zv-kt', null, l), ic = E('i', null, TONEICON[t], tw); ic.setAttribute('aria-hidden', 'true'); tw.appendChild(D.createTextNode(' ' + TONEWORD[t])); }
    var v = E('div', 'zv-kv', null, box);
    if (nr) { v.textContent = typeof o.notRead === 'string' ? 'not read' : 'not read'; box.setAttribute('data-state', 'not-read'); E('div', 'zv-ks', typeof o.notRead === 'string' ? o.notRead : (o.sub || 'not read yet'), box); return box; }
    v.textContent = typeof o.value === 'number' ? fmt(o.value, { unit: o.unit === '%' ? '%' : '', dp: o.dp, compact: o.compact }) : String(o.value);
    if (o.unit && o.unit !== '%') E('small', null, o.unit, v);
    var dl = o.delta, now = num(o.value);
    if (dl && fin(num(dl.prev)) && now != null) {
      var dd = now - dl.prev, pc = dl.prev !== 0 ? Math.round(100 * dd / Math.abs(dl.prev)) : null, gw = dl.goodWhen || 'up';
      var cls = dd === 0 ? 'flat' : gw === 'none' ? 'flat' : (dd > 0) === (gw === 'up') ? 'up' : 'down';
      var de = E('div', 'zv-kd ' + cls, null, box); E('span', null, dd > 0 ? '▲' : dd < 0 ? '▼' : '▬', de).setAttribute('aria-hidden', 'true');
      E('span', null, (dd > 0 ? '+' : '') + fmt(dd, { unit: o.unit === '%' ? '%' : '', dp: o.dp }) + (pc != null && o.unit !== '%' ? ' (' + (pc > 0 ? '+' : '') + pc + '%)' : '') + ' ' + (dl.period || 'vs the previous period'), de);
      E('span', 'zv-sr', cls === 'up' ? '(better)' : cls === 'down' ? '(worse)' : '', de);
    }
    if (o.sub) E('div', 'zv-ks', o.sub, box);
    if (o.spark && o.spark.filter(fin).length >= 2) { var sp = E('div', null, null, box); spark(sp, o.spark, { label: o.label, tone: o.tone, height: 26 }); }
    return box;
  }

  // ---- radial gauge / score dial ----
  function gauge(el, o) {
    o = o || {}; var max = o.max || 100, v = num(o.value), bands = o.bands || [{ to: 50, tone: 'bad' }, { to: 75, tone: 'warn' }, { to: max, tone: 'ok' }];
    var fig = frame(el, 'gauge', o), size = o.size || 150, w = size, h = Math.round(size * 0.9), cx = w / 2, cy = size / 2, r = size / 2 - 12, a0 = -210, a1 = 30;
    var band = v == null ? null : (bands.filter(function (b) { return v <= b.to; })[0] || bands[bands.length - 1]);
    var svg = svgIn(fig, w, h, { title: o.title || (o.label || 'Score') + ' gauge', desc: o.desc || ((o.label || 'Score') + ': ' + (v == null ? 'not read' : fmt(v, { unit: o.unit }) + ' of ' + max + (band ? ', ' + (TONEWORD[tone(band.tone)] || '') + ' band' : ''))) });
    var pt = function (deg, rr) { var a = deg * Math.PI / 180; return [cx + rr * Math.cos(a), cy + rr * Math.sin(a)]; };
    var arc = function (from, to, rr) { var p = pt(from, rr), q = pt(to, rr); return 'M' + p[0].toFixed(2) + ',' + p[1].toFixed(2) + 'A' + rr + ',' + rr + ' 0 ' + (to - from > 180 ? 1 : 0) + ' 1 ' + q[0].toFixed(2) + ',' + q[1].toFixed(2); };
    var ang = function (x) { return a0 + Math.max(0, Math.min(1, x / max)) * (a1 - a0); }, prev = 0;
    bands.forEach(function (b) { S('path', { d: arc(ang(prev) + (prev ? 0.8 : 0), ang(b.to), r), fill: 'none', stroke: col(tone(b.tone)), 'stroke-width': 4, opacity: 0.35 }, svg); prev = b.to; });
    S('path', { d: arc(a0, a1, r - 9), fill: 'none', stroke: col('grid'), 'stroke-width': 10, 'stroke-linecap': 'round' }, svg);
    if (v != null && v > 0) S('path', { d: arc(a0, ang(v), r - 9), fill: 'none', stroke: col(tone(band && band.tone)), 'stroke-width': 10, 'stroke-linecap': 'round', 'data-zv-value': '' }, svg);
    T(v == null ? 'not read' : fmt(v, { unit: o.unit }), { x: cx, y: cy + (v == null ? 4 : 8), 'text-anchor': 'middle', class: 'zv-strong', style: 'font-size:' + (v == null ? 13 : Math.round(size / 5)) + 'px' }, svg);
    if (o.label) T(clip(o.label, 26), { x: cx, y: h - 2, 'text-anchor': 'middle' }, svg);
    if (band && TONEWORD[tone(band.tone)]) T(TONEICON[tone(band.tone)] + ' ' + TONEWORD[tone(band.tone)], { x: cx, y: cy + 24, 'text-anchor': 'middle', style: 'font-size:10.5px' }, svg);
    if (o.sub) E('div', 'zv-ks', o.sub, fig).style.textAlign = 'center';
    fig.setAttribute('data-state', v == null ? 'not-read' : 'read'); return fig;
  }

  // ---- bullet chart: value against a target ----
  function bullet(el, rows, o) {
    o = o || {}; rows = Array.isArray(rows) ? rows : [rows]; var fig = frame(el, 'bullet', o);
    var draw = function () {
      fig.textContent = ''; var w = width(el), rtl = isRtl(el), rh = 34, h = rows.length * rh + 4, lw = Math.min(170, Math.round(w * 0.34)), pw = w - lw - 70;
      var svg = svgIn(fig, w, h, { title: o.title || 'Value against target', desc: o.desc || rows.map(function (r) { return r.label + ': ' + fmt(num(r.value), { unit: r.unit }) + (r.target != null ? ' (target ' + fmt(r.target, { unit: r.unit }) + ')' : ''); }).join('; ') }, true);
      rows.forEach(function (r, i) {
        var max = r.max || Math.max(num(r.value) || 0, r.target || 0) * 1.15 || 1, y = i * rh + 6, v = num(r.value), sx = function (x) { var p = Math.max(0, Math.min(1, x / max)) * pw; return rtl ? w - lw - p : lw + p; };
        T(clip(r.label, Math.floor(lw / 6.4)), { x: rtl ? w - 4 : 0, y: y + 14, 'text-anchor': rtl ? 'end' : 'start', class: 'zv-strong', style: 'font-weight:500' }, svg);
        S('rect', { x: rtl ? w - lw - pw : lw, y: y + 4, width: pw, height: 14, rx: 3, fill: col('wash') }, svg);
        if (v != null) { var x0 = sx(0), x1 = sx(v), m = S('path', { d: barPath(Math.min(x0, x1), y + 7, Math.abs(x1 - x0), 8, rtl ? 'left' : 'right'), fill: col(r.tone ? tone(r.tone) : 's1') }, svg);
          bindMark(fig, m, r.label + ': ' + fmt(v, { unit: r.unit }) + (r.target != null ? ', target ' + fmt(r.target, { unit: r.unit }) : ''), function () { return { title: r.label, rows: [{ v: fmt(v, { unit: r.unit }), l: 'now' }].concat(r.target != null ? [{ v: fmt(r.target, { unit: r.unit }), l: 'target' }] : []) }; }, r.onSelect); }
        if (r.target != null) { var tx = sx(r.target); S('line', { x1: tx, x2: tx, y1: y + 2, y2: y + 20, stroke: col('ink'), 'stroke-width': 2 }, svg); }
        T(v == null ? 'not read' : fmt(v, { unit: r.unit }), { x: rtl ? 4 : w - 4, y: y + 15, 'text-anchor': rtl ? 'start' : 'end', class: 'zv-strong' }, svg);
      });
      table(fig, o.title || 'Value against target', ['Item', 'Value', 'Target'], rows.map(function (r) { return [r.label, fmt(num(r.value), { unit: r.unit }), r.target == null ? '–' : fmt(r.target, { unit: r.unit })]; }), o.table);
    };
    draw(); track(el, draw); return fig;
  }

  // ---- bars: stacked / grouped, vertical / horizontal ----
  function bars(el, o) {
    o = o || {}; var C = (o.categories || []).map(String), SR = (o.series || []).filter(function (s) { return s && Array.isArray(s.values); });
    if (!C.length || !SR.length) return empty(el, o.empty || 'No data to chart yet.', o);
    var fig = frame(el, 'bars', o);
    var colorOf = function (s, si) { return s.tone ? col(tone(s.tone)) : slot(s.slot != null ? s.slot : si); };
    var draw = function () {
      fig.textContent = ''; var w = width(el), rtl = isRtl(el), hz = !!o.horizontal, st = !!o.stacked && SR.length > 1, unit = o.unit;
      var tot = C.map(function (_, i) { return SR.reduce(function (a, s) { return a + (num(s.values[i]) || 0); }, 0); });
      var mx = st ? Math.max.apply(null, tot.concat([0])) : Math.max.apply(null, SR.map(function (s) { return Math.max.apply(null, s.values.map(function (v) { return num(v) || 0; })); }).concat([0]));
      var tk = ticks(0, mx || 1, 4), top = tk[tk.length - 1];
      var svg, plot = function (x) { return x / top; };
      if (hz) {
        var lw = Math.min(Math.round(w * 0.36), 10 + 7 * Math.max.apply(null, C.map(function (c) { return Math.min(c.length, 34); }))), rowH = Math.max(18, Math.min(34, (o.rowHeight || 26))), band = st || SR.length === 1 ? 1 : SR.length;
        var h = C.length * rowH + 22, pw = w - lw - 44, x0 = rtl ? w - lw : lw;
        svg = svgIn(fig, w, h, o, true); setDesc(svg, C.length + ' categories: ' + C.map(function (c, i) { return c + ' ' + fmt(tot[i], { unit: unit }); }).join(', '));
        tk.forEach(function (t) { var x = rtl ? x0 - plot(t) * pw : x0 + plot(t) * pw; S('line', { x1: x, x2: x, y1: 0, y2: h - 18, class: t ? 'zv-grid' : 'zv-axis' }, svg); T(fmt(t, { unit: unit === '%' ? '%' : '' }), { x: x, y: h - 4, 'text-anchor': 'middle' }, svg); });
        C.forEach(function (c, i) {
          var y = i * rowH, th = Math.min(24, (rowH - 6) / band), acc = 0;
          T(clip(c, Math.floor((lw - 10) / 7)), { x: rtl ? w - 2 : lw - 8, y: y + rowH / 2 + 4, 'text-anchor': 'end' }, svg);
          SR.forEach(function (s, si) {
            var v = num(s.values[i]); if (v == null || v <= 0) return;
            var len = plot(v) * pw, by = st || SR.length === 1 ? y + (rowH - th) / 2 : y + (rowH - th * band) / 2 + si * th, gap = st && acc > 0 ? 2 : 0, last = !st || !SR.slice(si + 1).some(function (q) { return (num(q.values[i]) || 0) > 0; });
            var bx = rtl ? x0 - plot(acc) * pw - len + 0 : x0 + plot(acc) * pw + gap, bw = Math.max(1, len - gap);
            var m = S('path', { d: barPath(bx, by + (st || SR.length === 1 ? 0 : 1), bw, th - (st || SR.length === 1 ? 0 : 2), last ? (rtl ? 'left' : 'right') : 'none'), fill: colorOf(s, si) }, svg);
            bindMark(fig, m, c + ', ' + (s.name || '') + ': ' + fmt(v, { unit: unit }), function () { return { title: c, rows: SR.map(function (q, qi) { return { v: fmt(num(q.values[i]), { unit: unit, na: '–' }), l: q.name, color: colorOf(q, qi) }; }) }; }, o.onSelect ? function () { o.onSelect(i, si); } : null);
            if (st) acc += v;
          });
          var end = st || SR.length === 1 ? (st ? tot[i] : num(SR[0].values[i])) : null;
          if (end != null && o.labels !== false) { var ex = plot(end) * pw; T(fmt(end, { unit: unit }), { x: rtl ? x0 - ex - 4 : x0 + ex + 4, y: y + rowH / 2 + 4, 'text-anchor': rtl ? 'end' : 'start', class: 'zv-strong', style: 'font-weight:600' }, svg); }
        });
      } else {
        var h2 = o.height || 200, pl = 38, pb = 24, ph = h2 - pb - 8, pw2 = w - pl - 6, cw = pw2 / C.length, grp = st || SR.length === 1 ? 1 : SR.length, bw2 = Math.min(24, (cw * 0.7) / grp);
        svg = svgIn(fig, w, h2, o, true); setDesc(svg, C.length + ' categories: ' + C.map(function (c, i) { return c + ' ' + fmt(tot[i], { unit: unit }); }).join(', '));
        var Y = function (v) { return 8 + ph - plot(v) * ph; };
        tk.forEach(function (t) { S('line', { x1: pl, x2: w - 4, y1: Y(t), y2: Y(t), class: t ? 'zv-grid' : 'zv-axis' }, svg); T(fmt(t, { unit: unit === '%' ? '%' : '' }), { x: pl - 6, y: Y(t) + 4, 'text-anchor': 'end' }, svg); });
        var every = Math.max(1, Math.ceil(C.length / Math.max(1, Math.floor(pw2 / 56))));
        C.forEach(function (c, ci) {
          var i = rtl ? C.length - 1 - ci : ci, cx = pl + ci * cw + cw / 2, acc = 0;
          if (ci % every === 0) T(clip(C[i], Math.max(4, Math.floor(cw * every / 6.5))), { x: cx, y: h2 - 6, 'text-anchor': 'middle' }, svg);
          SR.forEach(function (s, si) {
            var v = num(s.values[i]); if (v == null || v <= 0) return;
            var bx = grp === 1 ? cx - bw2 / 2 : cx - bw2 * grp / 2 + si * bw2 + 1, top2 = Y(acc + v), base = Y(acc) - (st && acc > 0 ? 2 : 0), last = !st || !SR.slice(si + 1).some(function (q) { return (num(q.values[i]) || 0) > 0; });
            var m = S('path', { d: barPath(bx, top2, grp === 1 ? bw2 : bw2 - 2, Math.max(1, base - top2), last ? 'top' : 'none'), fill: colorOf(s, si) }, svg);
            bindMark(fig, m, C[i] + ', ' + (s.name || '') + ': ' + fmt(v, { unit: unit }), function () { return { title: C[i], rows: SR.map(function (q, qi) { return { v: fmt(num(q.values[i]), { unit: unit, na: '–' }), l: q.name, color: colorOf(q, qi) }; }) }; }, o.onSelect ? function () { o.onSelect(i, si); } : null);
            if (st) acc += v;
          });
        });
      }
      if (SR.length > 1) legend(fig, SR.map(function (s, si) { return { label: s.name, color: colorOf(s, si) }; }));
      table(fig, o.title || 'Data', ['Category'].concat(SR.map(function (s) { return s.name || 'Value'; })), C.map(function (c, i) { return [c].concat(SR.map(function (s) { return fmt(num(s.values[i]), { unit: unit, na: '–', compact: false }); })); }), o.table);
    };
    draw(); track(el, draw); return fig;
  }
  // horizontal ranked bars, largest first, one series (one colour unless a tone is given per item)
  function ranked(el, o) {
    o = o || {}; var it = (o.items || []).filter(function (x) { return num(x.value) != null; }).sort(function (a, b) { return num(b.value) - num(a.value); }).slice(0, o.max || 10);
    if (!it.length) return empty(el, o.empty || 'Nothing to rank yet.', o);
    var anyTone = it.some(function (x) { return x.tone; });
    if (!anyTone) return bars(el, Object.assign({}, o, { categories: it.map(function (x) { return x.label; }), series: [{ name: o.name || 'Value', values: it.map(function (x) { return num(x.value); }) }], horizontal: true, onSelect: o.onSelect ? function (i) { o.onSelect(i, it[i]); } : null }));
    // a tone per item: one series per tone, each value in its own row (legend lists the tones)
    var tones = []; it.forEach(function (x) { if (tones.indexOf(x.tone || '') < 0) tones.push(x.tone || ''); });
    return bars(el, Object.assign({}, o, { categories: it.map(function (x) { return x.label; }), stacked: true, horizontal: true,
      series: tones.map(function (t) { return { name: o.toneNames && o.toneNames[t] || (TONEWORD[tone(t)] || 'Value'), tone: t || null, values: it.map(function (x) { return (x.tone || '') === t ? num(x.value) : null; }) }; }), onSelect: o.onSelect ? function (i) { o.onSelect(i, it[i]); } : null }));
  }

  // ---- donut with the total in the centre ----
  function donut(el, o) {
    o = o || {}; var it = (o.items || []).map(function (x) { return { label: String(x.label), value: num(x.value), tone: x.tone }; }).filter(function (x) { return x.value != null && x.value > 0; });
    if (it.length > 6) { var rest = it.slice(5).reduce(function (a, x) { return a + x.value; }, 0); it = it.slice(0, 5).concat([{ label: 'Other', value: rest, tone: 'mute' }]); }
    var total = it.reduce(function (a, x) { return a + x.value; }, 0);
    if (!total) return empty(el, o.empty || 'Nothing to show yet.', o);
    var fig = frame(el, 'donut', o), size = o.size || 150, r = size / 2 - 4, ri = r * 0.68, cx = size / 2, cy = size / 2;
    var plain = it.filter(function (x) { return !x.tone; }), colorOf = function (x) { return x.tone ? col(tone(x.tone)) : slot(plain.indexOf(x)); };
    var svg = svgIn(fig, size, size, o, true); setDesc(svg, 'Total ' + fmt(total, { unit: o.unit }) + ': ' + it.map(function (x) { return x.label + ' ' + fmt(x.value, { unit: o.unit }) + ' (' + Math.round(100 * x.value / total) + '%)'; }).join(', '));
    var a = -Math.PI / 2, gap = it.length > 1 ? 0.02 : 0;
    it.forEach(function (x, i) {
      var sw = 2 * Math.PI * x.value / total, b0 = a + gap / 2, b1 = a + sw - gap / 2; a += sw; if (b1 <= b0) return;
      var big = b1 - b0 > Math.PI ? 1 : 0, P = function (ang, rr) { return (cx + rr * Math.cos(ang)).toFixed(2) + ',' + (cy + rr * Math.sin(ang)).toFixed(2); };
      var d = it.length === 1 ? 'M' + cx + ',' + (cy - r) + 'A' + r + ',' + r + ' 0 1 1 ' + (cx - 0.01) + ',' + (cy - r) + 'L' + (cx - 0.01) + ',' + (cy - ri) + 'A' + ri + ',' + ri + ' 0 1 0 ' + cx + ',' + (cy - ri) + 'Z'
        : 'M' + P(b0, r) + 'A' + r + ',' + r + ' 0 ' + big + ' 1 ' + P(b1, r) + 'L' + P(b1, ri) + 'A' + ri + ',' + ri + ' 0 ' + big + ' 0 ' + P(b0, ri) + 'Z';
      var m = S('path', { d: d, fill: colorOf(x, i) }, svg);
      bindMark(fig, m, x.label + ': ' + fmt(x.value, { unit: o.unit }) + ', ' + Math.round(100 * x.value / total) + '%', function () { return { title: x.label, rows: [{ v: fmt(x.value, { unit: o.unit }), l: Math.round(100 * x.value / total) + '% of ' + fmt(total, { unit: o.unit }), color: colorOf(x, i) }] }; }, o.onSelect ? function () { o.onSelect(i); } : null);
    });
    T(o.centre != null ? o.centre : fmt(total, { unit: o.unit }), { x: cx, y: cy + 4, 'text-anchor': 'middle', class: 'zv-strong', style: 'font-size:' + Math.round(size / 7) + 'px' }, svg);
    if (o.centreLabel) T(clip(o.centreLabel, 18), { x: cx, y: cy + 20, 'text-anchor': 'middle', style: 'font-size:10.5px' }, svg);
    legend(fig, it.map(function (x, i) { return { label: x.label, color: colorOf(x, i), value: fmt(x.value, { unit: o.unit }) }; }));
    table(fig, o.title || 'Data', ['Part', 'Value', 'Share'], it.map(function (x) { return [x.label, fmt(x.value, { unit: o.unit, compact: false }), Math.round(100 * x.value / total) + '%']; }), o.table);
    return fig;
  }

  // ---- time series: lines, anomaly band, forecast cone, annotations, crosshair ----
  function timeseries(el, o) {
    o = o || {}; var I = window.zybInsights;
    var SR = (o.series || []).map(function (s) {
      var P = Array.isArray(s.points) ? s.points.map(function (p) { return { t: p.t, v: num(p.v != null ? p.v : p.value) }; }) : (s.values || []).map(function (v, i) { return { t: o.labels ? o.labels[i] : i, v: num(v) }; });
      return { name: s.name || 'Value', tone: s.tone, slot: s.slot, P: P };
    }).filter(function (s) { return s.P.some(function (p) { return p.v != null; }); });
    if (!SR.length) return empty(el, o.empty || 'No history yet - the chart starts with the first readings.', o);
    var fig = frame(el, 'timeseries', o), n = Math.max.apply(null, SR.map(function (s) { return s.P.length; }));
    var times = SR[0].P.map(function (p) { return tms(p.t); }), timed = times.every(function (t) { return t != null; });
    var stepMs = timed && n > 1 ? (times[n - 1] - times[0]) / (n - 1) : null, hours = stepMs != null && stepMs < 20 * 3600000;
    var vals0 = SR[0].P.map(function (p) { return p.v; });
    var A = o.anomaly && I ? I.anomalies(vals0, { k: o.anomaly.k, floor: o.anomaly.floor != null ? o.anomaly.floor : 0 }) : null;
    var F = o.forecast && I ? I.forecast(vals0, { h: (o.forecast && o.forecast.h) || 7, step: o.step }) : null, fh = F && F.ok ? F.points.length : 0;
    // an unusual latest reading would steer the forecast: no cone until the series settles (the same rule as the insights)
    var lastI = -1; vals0.forEach(function (v, i) { if (v != null) lastI = i; });
    var held = fh && A && A.ok && A.anomalies.some(function (q) { return q.i === lastI; }); if (held) fh = 0;
    var colorOf = function (s, si) { return s.tone ? col(tone(s.tone)) : slot(s.slot != null ? s.slot : si); };
    var label = function (i) { if (i >= n) { return timed ? dlab(times[n - 1] + (i - n + 1) * stepMs, hours) + ' (forecast)' : '+' + (i - n + 1) + ' (forecast)'; } var t = SR[0].P[i] && SR[0].P[i].t; return timed ? dlab(times[i], hours) : String(t == null ? i + 1 : t); };
    var draw = function () {
      fig.textContent = ''; var w = width(el), h = o.height || 200, pl = 40, pr = 10, pt = 14, pb = 24, pw = w - pl - pr, ph = h - pt - pb, N = n + fh;
      var all = []; SR.forEach(function (s) { s.P.forEach(function (p) { if (p.v != null) all.push(p.v); }); });
      if (A && A.ok) all.push(A.lo, A.hi); if (fh) F.points.forEach(function (p) { all.push(p.lo, p.hi); });
      var lo = Math.min.apply(null, all), hi = Math.max.apply(null, all); if (o.zero !== false && lo > 0) lo = 0;
      var tk = ticks(lo, hi, 4); lo = tk[0]; hi = tk[tk.length - 1];
      var X = function (i) { return pl + (N > 1 ? i / (N - 1) : 0.5) * pw; }, Y = function (v) { return pt + ph - (v - lo) / (hi - lo) * ph; };
      var svg = svgIn(fig, w, h, o, true);
      var last = SR[0].P.filter(function (p) { return p.v != null; }).slice(-1)[0];
      setDesc(svg, SR.map(function (s) { var v = s.P.filter(function (p) { return p.v != null; }); return s.name + ': ' + v.length + ' readings, latest ' + fmt(v[v.length - 1].v, { unit: o.unit }); }).join('; ')
        + (A && A.ok ? '. Usual range ' + fmt(A.lo, { unit: o.unit }) + ' to ' + fmt(A.hi, { unit: o.unit }) + ', ' + A.anomalies.length + ' unusual point(s)' : '') + (fh ? '. Forecast ' + fh + ' steps: ' + fmt(F.points[fh - 1].v, { unit: o.unit }) + ' (' + F.interval + '% range ' + fmt(F.points[fh - 1].lo, { unit: o.unit }) + ' to ' + fmt(F.points[fh - 1].hi, { unit: o.unit }) + ')' : '') + '.');
      tk.forEach(function (t) { S('line', { x1: pl, x2: w - pr, y1: Y(t), y2: Y(t), class: t === lo ? 'zv-axis' : 'zv-grid' }, svg); T(fmt(t, { unit: o.unit === '%' ? '%' : '' }), { x: pl - 6, y: Y(t) + 4, 'text-anchor': 'end' }, svg); });
      if (A && A.ok && A.hi > A.lo) S('rect', { x: pl, y: Y(Math.min(hi, A.hi)), width: X(n - 1) - pl, height: Math.max(0, Y(Math.max(lo, A.lo)) - Y(Math.min(hi, A.hi))), fill: col('s1'), opacity: 0.08, 'data-zv-band': '' }, svg);
      if (fh) {
        var cone = 'M' + X(n - 1) + ',' + Y(last.v) + F.points.map(function (p, k) { return 'L' + X(n + k) + ',' + Y(p.hi); }).join('') + F.points.slice().reverse().map(function (p, k) { return 'L' + X(n + fh - 1 - k) + ',' + Y(p.lo); }).join('') + 'Z';
        S('path', { d: cone, fill: colorOf(SR[0], 0), opacity: 0.12, 'data-zv-cone': '' }, svg);
        S('path', { d: 'M' + X(n - 1) + ',' + Y(last.v) + F.points.map(function (p, k) { return 'L' + X(n + k) + ',' + Y(p.v); }).join(''), fill: 'none', stroke: colorOf(SR[0], 0), 'stroke-width': 2, 'stroke-dasharray': '5 4', 'data-zv-forecast': '' }, svg);
        S('line', { x1: X(n - 1), x2: X(n - 1), y1: pt, y2: pt + ph, class: 'zv-grid' }, svg); T('forecast', { x: X(n - 1) + 4, y: pt + ph - 4 }, svg);
      }
      (o.annotations || []).forEach(function (an) {
        var i = an.i != null ? an.i : timed ? times.indexOf(tms(an.t)) : -1; if (i < 0 || i >= n) return;
        S('line', { x1: X(i), x2: X(i), y1: pt, y2: pt + ph, stroke: col('ink2'), 'stroke-width': 1, opacity: 0.6, 'data-zv-annotation': '' }, svg); T(clip(an.label, 24), { x: X(i) + 3, y: pt + 10 }, svg);
      });
      SR.forEach(function (s, si) {
        var d = '', pen = false; s.P.forEach(function (p, i) { if (p.v == null) { pen = false; return; } d += (pen ? 'L' : 'M') + X(i).toFixed(1) + ',' + Y(p.v).toFixed(1); pen = true; });
        if (SR.length === 1 && o.area !== false) { var pts = s.P.map(function (p, i) { return p.v == null ? null : [X(i), Y(p.v)]; }).filter(Boolean); if (pts.length > 1) S('path', { d: 'M' + pts[0][0] + ',' + Y(lo) + pts.map(function (q) { return 'L' + q[0] + ',' + q[1]; }).join('') + 'L' + pts[pts.length - 1][0] + ',' + Y(lo) + 'Z', fill: colorOf(s, si), opacity: 0.1 }, svg); }
        S('path', { d: d, fill: 'none', stroke: colorOf(s, si), 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }, svg);
        var lp = s.P.map(function (p, i) { return [i, p.v]; }).filter(function (q) { return q[1] != null; }).slice(-1)[0];
        S('circle', { cx: X(lp[0]), cy: Y(lp[1]), r: 4, fill: colorOf(s, si), stroke: col('surface'), 'stroke-width': 2 }, svg);
      });
      if (A && A.ok) A.anomalies.forEach(function (q) { S('circle', { cx: X(q.i), cy: Y(q.v), r: 5, fill: col('crit'), stroke: col('surface'), 'stroke-width': 2, 'data-zv-anomaly': '' }, svg); });
      // x labels: first, middle, last (+ the forecast end)
      // a label is dropped when it would collide with the one before it (narrow charts); the first and the last always stay
      var XL = [0, Math.floor((n - 1) / 2), n - 1].concat(fh ? [N - 1] : []).filter(function (v, i, a) { return a.indexOf(v) === i; });
      XL = XL.filter(function (v, k) { return k === 0 || k === XL.length - 1 ? true : X(v) - X(0) >= 70 && X(XL[XL.length - 1]) - X(v) >= 70; });
      XL.forEach(function (i, k, arr) { T(label(i).replace(' (forecast)', ''), { x: X(i), y: h - 6, 'text-anchor': k === 0 ? 'start' : k === arr.length - 1 ? 'end' : 'middle' }, svg); });
      // crosshair: pointer and keyboard (arrow keys, Home, End)
      var cross = S('line', { y1: pt, y2: pt + ph, stroke: col('ink2'), 'stroke-width': 1, visibility: 'hidden' }, svg), cur = -1;
      var at = function (i) {
        cur = Math.max(0, Math.min(N - 1, i)); cross.setAttribute('x1', X(cur)); cross.setAttribute('x2', X(cur)); cross.setAttribute('visibility', 'visible');
        var rows = cur < n ? SR.map(function (s, si) { var p = s.P[cur]; return { v: fmt(p ? p.v : null, { unit: o.unit, na: '–' }), l: s.name, color: colorOf(s, si) }; }) : [{ v: fmt(F.points[cur - n].v, { unit: o.unit }), l: 'forecast, ' + F.interval + '% range ' + fmt(F.points[cur - n].lo, { unit: o.unit }) + ' to ' + fmt(F.points[cur - n].hi, { unit: o.unit }), color: colorOf(SR[0], 0) }];
        if (A && A.ok && cur < n) { var an = A.anomalies.filter(function (q) { return q.i === cur; })[0]; if (an) rows.push({ v: 'unusual', l: 'usually ' + fmt(A.lo, { unit: o.unit }) + ' to ' + fmt(A.hi, { unit: o.unit }), color: col('crit') }); }
        var fr = fig.getBoundingClientRect(), sr = svg.getBoundingClientRect(); showTip(fig, X(cur) * (sr.width / w) + sr.left - fr.left, pt + sr.top - fr.top + 20, label(cur), rows);
      };
      var hit = S('rect', { x: pl, y: pt, width: pw, height: ph, fill: 'transparent' }, svg);
      hit.addEventListener('pointermove', function (ev) { var sr = svg.getBoundingClientRect(), x = (ev.clientX - sr.left) * (w / sr.width); at(Math.round((x - pl) / pw * (N - 1))); });
      hit.addEventListener('pointerleave', function () { cross.setAttribute('visibility', 'hidden'); hideTip(fig); });
      svg.setAttribute('tabindex', '0');
      svg.addEventListener('keydown', function (ev) { var k = ev.key; if (k === 'ArrowRight' || k === 'ArrowLeft' || k === 'Home' || k === 'End') { ev.preventDefault(); at(k === 'Home' ? 0 : k === 'End' ? N - 1 : (cur < 0 ? N - 1 : cur + (k === 'ArrowRight' ? 1 : -1))); } });
      svg.addEventListener('focus', function () { at(cur < 0 ? n - 1 : cur); }); svg.addEventListener('blur', function () { cross.setAttribute('visibility', 'hidden'); hideTip(fig); });
      var lg = SR.map(function (s, si) { return { label: s.name, color: colorOf(s, si), line: true }; });
      if (A && A.ok) lg.push({ label: 'usual range (median ± ' + A.k + ' robust SD)', color: 'rgba(79,155,216,.25)' });
      if (fh) lg.push({ label: 'forecast, ' + F.interval + '% range', color: colorOf(SR[0], 0), line: true });
      if (lg.length > 1) legend(fig, lg);
      if (o.forecast && F && !F.ok) { var nt = E('div', 'zv-ks', 'Forecast ' + F.text + '.', fig); nt.setAttribute('data-zv-need', ''); }
      if (held) { var nh = E('div', 'zv-ks', 'No forecast while the latest reading is unusual - it would steer the forecast.', fig); nh.setAttribute('data-zv-held', ''); }
      var head = ['When'].concat(SR.map(function (s) { return s.name; })), rows = [];
      for (var i = 0; i < n; i++) rows.push([label(i)].concat(SR.map(function (s) { var p = s.P[i]; return fmt(p ? p.v : null, { unit: o.unit, na: '–', compact: false }); })));
      if (fh) F.points.forEach(function (p, k) { rows.push([label(n + k)].concat(SR.map(function (s, si) { return si ? '–' : fmt(p.v, { unit: o.unit }) + ' (' + fmt(p.lo, { unit: o.unit }) + '–' + fmt(p.hi, { unit: o.unit }) + ')'; }))); });
      table(fig, o.title || 'Data', head, rows, o.table);
    };
    draw(); track(el, draw); return fig;
  }

  // ---- heatmap: hour of week, or calendar (one hue, light to dark) ----
  function heatmap(el, o) {
    o = o || {}; var kind = o.kind || 'week', cells = [], rowsL, colsL;
    if (kind === 'week') {
      var M = o.matrix; rowsL = DAYS; colsL = []; for (var hh = 0; hh < 24; hh++) colsL.push(String(hh).padStart(2, '0'));
      if (!M) { M = DAYS.map(function () { return new Array(24).fill(null); }); (o.points || []).forEach(function (p) { var t = tms(p.t), v = num(p.v); if (t == null || v == null) return; var d = new Date(t); M[d.getDay()][d.getHours()] = (M[d.getDay()][d.getHours()] || 0) + v; }); }
      M.forEach(function (r, ri) { r.forEach(function (v, ci) { cells.push({ r: ri, c: ci, v: num(v), label: DAYS[ri] + ' ' + colsL[ci] + ':00' }); }); });
    } else {
      var P = (o.points || []).map(function (p) { return { t: tms(p.t), v: num(p.v) }; }).filter(function (p) { return p.t != null; }).sort(function (a, b) { return a.t - b.t; });
      if (P.length) { var t0 = new Date(P[0].t); t0.setHours(0, 0, 0, 0); var start = t0.getTime() - t0.getDay() * 86400000; rowsL = DAYS; colsL = [];
        P.forEach(function (p) { var c = Math.floor((p.t - start) / (7 * 86400000)), r = new Date(p.t).getDay(); cells.push({ r: r, c: c, v: p.v, label: new Date(p.t).toISOString().slice(0, 10) }); });
        var nc = Math.max.apply(null, cells.map(function (x) { return x.c; })) + 1; for (var k = 0; k < nc; k++) { var d0 = new Date(start + k * 7 * 86400000); colsL.push(d0.getDate() <= 7 ? MON[d0.getMonth()] : ''); } }
    }
    var V = cells.map(function (x) { return x.v; }).filter(fin);
    if (!V.length) return empty(el, o.empty || 'No readings yet for this view.', o);
    var fig = frame(el, 'heatmap', o), lo = Math.min.apply(null, V), hi = Math.max.apply(null, V);
    var draw = function () {
      fig.textContent = ''; var w = width(el), lw = 32, nc2 = colsL.length, cw = Math.max(6, Math.min(28, (w - lw - 4) / nc2)), ch = kind === 'week' ? Math.min(22, cw * 0.9 + 4) : cw, h = 7 * ch + 22;
      var svg = svgIn(fig, Math.min(w, lw + nc2 * cw + 4), h, o, true), mx = cells.reduce(function (a, b) { return b.v != null && (!a || b.v > a.v) ? b : a; }, null);
      setDesc(svg, cells.filter(function (x) { return x.v != null; }).length + ' readings from ' + fmt(lo, { unit: o.unit }) + ' to ' + fmt(hi, { unit: o.unit }) + (mx ? '; highest ' + mx.label + ' (' + fmt(mx.v, { unit: o.unit }) + ')' : '') + '.');
      rowsL.forEach(function (r, ri) { if (kind === 'week' || ri % 2) T(r, { x: 0, y: ri * ch + ch / 2 + 4 }, svg); });
      colsL.forEach(function (c, ci) { if (c && (kind !== 'week' || ci % 3 === 0)) T(c, { x: lw + ci * cw, y: h - 6 }, svg); });
      var map = {}, cur = null;
      cells.forEach(function (x) {
        var rr = S('rect', { x: lw + x.c * cw + 1, y: x.r * ch + 1, width: cw - 2, height: ch - 2, rx: 2, fill: x.v == null ? 'none' : col('s1'), 'fill-opacity': x.v == null ? 0 : (0.1 + 0.9 * (hi > lo ? (x.v - lo) / (hi - lo) : 1)).toFixed(3), stroke: x.v == null ? col('grid') : 'none' }, svg);
        map[x.r + ':' + x.c] = { el: rr, x: x };
        rr.addEventListener('pointerenter', function (ev) { var p = local(fig, ev); showTip(fig, p.x, p.y, x.label, [{ v: x.v == null ? 'no reading' : fmt(x.v, { unit: o.unit }), l: o.valueLabel || '' }]); });
        rr.addEventListener('pointerleave', function () { hideTip(fig); });
      });
      // keyboard: the grid takes focus, arrow keys move between cells
      svg.setAttribute('tabindex', '0');
      var focusCell = function (r, c) { var m = map[r + ':' + c]; if (!m) return; if (cur) cur.el.classList.remove('zv-on'); cur = m; m.el.classList.add('zv-mark', 'zv-on'); var p = markPos(fig, m.el); showTip(fig, p.x, p.y, m.x.label, [{ v: m.x.v == null ? 'no reading' : fmt(m.x.v, { unit: o.unit }), l: o.valueLabel || '' }]); };
      svg.addEventListener('focus', function () { focusCell(cur ? cur.x.r : mx.r, cur ? cur.x.c : mx.c); });
      svg.addEventListener('blur', function () { if (cur) cur.el.classList.remove('zv-on'); hideTip(fig); });
      svg.addEventListener('keydown', function (ev) { if (!cur) return; var r = cur.x.r, c = cur.x.c, dx = { ArrowRight: [0, 1], ArrowLeft: [0, -1], ArrowUp: [-1, 0], ArrowDown: [1, 0] }[ev.key]; if (!dx) return; ev.preventDefault(); if (map[(r + dx[0]) + ':' + (c + dx[1])]) focusCell(r + dx[0], c + dx[1]); });
      var lgd = E('div', 'zv-ks', 'Lighter = fewer, darker = more · ' + fmt(lo, { unit: o.unit }) + ' to ' + fmt(hi, { unit: o.unit }), fig); lgd.setAttribute('data-zv-scale', '');
      table(fig, o.title || 'Data', ['When', o.valueLabel || 'Value'], cells.filter(function (x) { return x.v != null; }).map(function (x) { return [x.label, fmt(x.v, { unit: o.unit, compact: false })]; }), o.table);
    };
    draw(); track(el, draw); return fig;
  }

  // ---- treemap (squarified) ----
  function squarify(items, x, y, w, h) {
    var out = [], tot = items.reduce(function (a, b) { return a + b.value; }, 0); if (!tot) return out;
    var sc = w * h / tot, rest = items.map(function (it) { return { it: it, a: it.value * sc }; });
    function worst(row, side) { var s = row.reduce(function (a, b) { return a + b.a; }, 0), mx = Math.max.apply(null, row.map(function (r) { return r.a; })), mn = Math.min.apply(null, row.map(function (r) { return r.a; })); return Math.max(side * side * mx / (s * s), s * s / (side * side * mn)); }
    while (rest.length) {
      var side = Math.min(w, h), row = [rest.shift()];
      while (rest.length && worst(row.concat([rest[0]]), side) <= worst(row, side)) row.push(rest.shift());
      var s = row.reduce(function (a, b) { return a + b.a; }, 0), off = 0;
      if (w >= h) { var cw = s / h; row.forEach(function (r) { var rh = r.a / cw; out.push({ it: r.it, x: x, y: y + off, w: cw, h: rh }); off += rh; }); x += cw; w -= cw; }
      else { var chh = s / w; row.forEach(function (r) { var rw = r.a / chh; out.push({ it: r.it, x: x + off, y: y, w: rw, h: chh }); off += rw; }); y += chh; h -= chh; }
    }
    return out;
  }
  function treemap(el, o) {
    o = o || {}; var it = (o.items || []).map(function (x, i) { return { label: String(x.label), value: num(x.value), tone: x.tone, i: i }; }).filter(function (x) { return x.value > 0; }).sort(function (a, b) { return b.value - a.value; });
    if (it.length > 8) { var rest = it.slice(7).reduce(function (a, x) { return a + x.value; }, 0); it = it.slice(0, 7).concat([{ label: 'Other', value: rest, tone: 'mute', i: -1 }]); }
    if (!it.length) return empty(el, o.empty || 'Nothing to show yet.', o);
    var fig = frame(el, 'treemap', o), total = it.reduce(function (a, x) { return a + x.value; }, 0);
    var plain = it.filter(function (x) { return !x.tone; }), colorOf = function (x) { return x.tone ? col(tone(x.tone)) : slot(plain.indexOf(x)); };
    var draw = function () {
      fig.textContent = ''; var w = width(el), h = o.height || 180, rtl = isRtl(el), svg = svgIn(fig, w, h, o, true);
      setDesc(svg, it.map(function (x) { return x.label + ' ' + fmt(x.value, { unit: o.unit }) + ' (' + Math.round(100 * x.value / total) + '%)'; }).join(', '));
      squarify(it, 0, 0, w, h).forEach(function (b, k) {
        var x = b.it, bx = rtl ? w - b.x - b.w : b.x, m = S('rect', { x: bx + 1, y: b.y + 1, width: Math.max(0, b.w - 2), height: Math.max(0, b.h - 2), rx: 3, fill: colorOf(x, it.indexOf(x)) }, svg);
        bindMark(fig, m, x.label + ': ' + fmt(x.value, { unit: o.unit }) + ', ' + Math.round(100 * x.value / total) + '%', function () { return { title: x.label, rows: [{ v: fmt(x.value, { unit: o.unit }), l: Math.round(100 * x.value / total) + '%', color: colorOf(x, it.indexOf(x)) }] }; }, o.onSelect && x.i >= 0 ? function () { o.onSelect(x.i); } : null);
        if (b.w > 54 && b.h > 30) { var tc = x.tone === 'warn' || (!x.tone && plain.indexOf(x) === 3) ? '#0b0b0b' : '#ffffff';
          var t1 = T(clip(x.label, Math.floor((b.w - 10) / 6.6)), { x: bx + 6, y: b.y + 15 }, svg); t1.style.fill = tc; t1.style.fontWeight = '600';
          var t2 = T(fmt(x.value, { unit: o.unit }), { x: bx + 6, y: b.y + 29 }, svg); t2.style.fill = tc; }
      });
      legend(fig, it.map(function (x, k) { return { label: x.label, color: colorOf(x, k) }; }));
      table(fig, o.title || 'Data', ['Part', 'Value', 'Share'], it.map(function (x) { return [x.label, fmt(x.value, { unit: o.unit, compact: false }), Math.round(100 * x.value / total) + '%']; }), o.table);
    };
    draw(); track(el, draw); return fig;
  }

  // ---- small multiples: one mini line per item, a shared scale by default ----
  function multiples(el, o) {
    o = o || {}; var it = (o.items || []).map(function (x) { var v = Array.isArray(x.points) ? x.points.map(function (p) { return num(p.v); }) : (x.values || []).map(num); return { name: String(x.name), v: v, unit: x.unit || o.unit, tone: x.tone, href: safeHref(x.href) }; });
    if (!it.length) return empty(el, o.empty || 'Nothing to show yet.', o);
    ensureCss(); el.textContent = ''; var fig = E('figure', 'zv zv-multiples', null, el); fig.setAttribute('data-zv', 'multiples');
    var all = []; it.forEach(function (x) { x.v.forEach(function (v) { if (v != null) all.push(v); }); });
    var lo = o.shared === false ? null : Math.min.apply(null, all.concat([0])), hi = o.shared === false ? null : Math.max.apply(null, all.concat([1]));
    var grid = E('div', 'zv-sm', null, fig); grid.setAttribute('role', 'list');
    it.forEach(function (x) {
      var cell = E(x.href ? 'a' : 'div', null, null, grid); cell.setAttribute('role', 'listitem'); if (x.href) cell.href = x.href;
      var pts = x.v.filter(fin), last = pts.length ? pts[pts.length - 1] : null;
      E('div', 'zv-smn', x.name, cell); E('div', 'zv-smv', last == null ? 'not read' : fmt(last, { unit: x.unit }), cell);
      var sp = E('div', null, null, cell);
      if (pts.length >= 2) {
        var w = 140, h = 34, l2 = lo == null ? Math.min.apply(null, pts) : lo, h2 = hi == null ? Math.max.apply(null, pts) : hi; if (h2 === l2) h2 = l2 + 1;
        var svg = svgIn(sp, w, h, { title: x.name, desc: x.name + ': ' + pts.length + ' readings, latest ' + fmt(last, { unit: x.unit }) + (lo != null ? ' (same scale as the others: ' + fmt(lo) + ' to ' + fmt(hi) + ')' : '') });
        svg.setAttribute('width', '100%'); svg.setAttribute('preserveAspectRatio', 'none');
        var d = '', pen = false; x.v.forEach(function (v, i) { if (v == null) { pen = false; return; } d += (pen ? 'L' : 'M') + (i / (x.v.length - 1) * (w - 4) + 2).toFixed(1) + ',' + (h - 2 - (v - l2) / (h2 - l2) * (h - 4)).toFixed(1); pen = true; });
        S('path', { d: d, fill: 'none', stroke: x.tone ? col(tone(x.tone)) : col('s1'), 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke' }, svg);
      } else E('div', 'zv-ks', pts.length ? 'one reading so far' : 'no reading yet', sp);
    });
    return fig;
  }

  // ---- status matrix: rows × checks ----
  var MXS = { ok: ['good', '✓', 'OK'], good: ['good', '✓', 'OK'], warn: ['warn', '!', 'Watch'], serious: ['serious', '▲', 'Serious'], bad: ['crit', '✕', 'Failing'], crit: ['crit', '✕', 'Failing'], na: ['mute', '–', 'Not read'], off: ['mute', '·', 'Not used'] };
  function matrix(el, o) {
    o = o || {}; var C = o.checks || [], R = o.rows || [];
    if (!C.length || !R.length) return empty(el, o.empty || 'Nothing to check yet.', o);
    ensureCss(); el.textContent = ''; var fig = E('figure', 'zv zv-matrix', null, el); fig.setAttribute('data-zv', 'matrix');
    var wrap = E('div', 'zv-wrap', null, fig), t = E('table', 'zv-mx', null, wrap); E('caption', 'zv-sr', o.title || 'Status by check', t);
    var hr = E('tr', null, null, E('thead', null, null, t)); E('th', null, o.rowHeader || '', hr).setAttribute('scope', 'col'); C.forEach(function (c) { E('th', null, c.label, hr).setAttribute('scope', 'col'); });
    var tb = E('tbody', null, null, t);
    R.forEach(function (r) {
      var tr = E('tr', null, null, tb), th = E('th', null, null, tr); th.setAttribute('scope', 'row'); var h = safeHref(r.href); if (h) { var a = E('a', null, r.label, th); a.href = h; } else th.textContent = r.label;
      C.forEach(function (c) {
        var cell = (r.cells || {})[c.id] || { state: 'na' }, st = MXS[cell.state] || MXS.na, td = E('td', st[0], null, tr); td.setAttribute('data-state', cell.state || 'na');
        E('i', null, st[1], td).setAttribute('aria-hidden', 'true'); E('span', 'zv-sr', st[2] + (cell.text ? ': ' + cell.text : ''), td);
        if (cell.text) { td.setAttribute('tabindex', '0'); var show = function (p) { showTip(fig, p.x, p.y, r.label + ' · ' + c.label, [{ v: st[2], l: cell.text }]); };
          td.addEventListener('pointerenter', function (ev) { show(local(fig, ev)); }); td.addEventListener('pointerleave', function () { hideTip(fig); });
          td.addEventListener('focus', function () { show(markPos(fig, td)); }); td.addEventListener('blur', function () { hideTip(fig); }); }
      });
    });
    legend(fig, ['ok', 'warn', 'bad', 'na'].map(function (k) { return { label: MXS[k][1] + ' ' + MXS[k][2], color: col(MXS[k][0]) }; }));
    return fig;
  }

  // ---- funnel / flow ----
  function funnel(el, o) {
    o = o || {}; var st = (o.stages || []).map(function (s) { return { label: String(s.label), value: num(s.value) }; });
    if (!st.length || st[0].value == null) return empty(el, o.empty || 'Nothing has entered the flow yet.', o);
    ensureCss(); el.textContent = ''; var fig = E('figure', 'zv zv-funnel', null, el); fig.setAttribute('data-zv', 'funnel');
    var box = E('div', 'zv-fn', null, fig), top = st[0].value || 1;
    st.forEach(function (s, i) {
      var r = E('div', 'zv-fr', null, box); E('span', null, s.label, r);
      var tr = E('span', 'zv-ftr', null, r), bar = E('i', null, null, tr); bar.style.width = (s.value == null ? 0 : Math.max(0.5, 100 * s.value / top)) + '%';
      tr.setAttribute('role', 'img'); tr.setAttribute('aria-label', s.label + ': ' + fmt(s.value, { unit: o.unit }) + (i ? ', ' + Math.round(100 * (s.value || 0) / top) + '% of the first stage' : ''));
      var v = E('span', null, null, r); E('span', 'zv-fv', fmt(s.value, { unit: o.unit }), v);
      if (i && st[i - 1].value) E('span', 'zv-fc', ' ' + Math.round(100 * (s.value || 0) / st[i - 1].value) + '% of previous', v);
    });
    return fig;
  }

  window.zybViz = { kpi: kpi, spark: spark, gauge: gauge, bullet: bullet, bars: bars, ranked: ranked, donut: donut, timeseries: timeseries, heatmap: heatmap, treemap: treemap,
    multiples: multiples, matrix: matrix, funnel: funnel, empty: empty, fmt: fmt, ticks: ticks, tone: tone, css: ensureCss, version: 1 };
})();
