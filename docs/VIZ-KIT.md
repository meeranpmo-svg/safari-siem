# Dashboard visual kit and AI insights

Two dependency-free scripts in `ui/vendor/` give every dashboard the same charts and the same explainable insights.
`vendor/zyb-charts.js` (Chart.js) keeps working; new visuals use the kit.

| File | Global | What it is |
|---|---|---|
| `vendor/zyb-viz.js` | `window.zybViz` | SVG / HTML charts: themed, accessible, RTL-aware, responsive, print-ready |
| `vendor/zyb-insights.js` | `window.zybInsights` (and `module.exports` in node) | Deterministic statistics and the "AI insights" strip. No model call. |

Load order on a page: `zyb-insights.js` first, then `zyb-viz.js`. The time series uses the insights script for its band and
forecast when it is loaded. Both files are in `install-dashboards.sh`.

## Rules

- **Never fabricate.** A value that was not read is `null` and shows as "not read" with what to connect. It is never 0.
  `zybViz.empty(el, text, {notRead: true})` is the empty state; it says what to connect or run.
- **Data reaches the page through `textContent` only.** Neither script writes data with `innerHTML`. Links are
  only same-folder page names (`/^[a-z0-9-]+\.html([?#]...)?$/`); anything else is dropped.
- **Colour follows the job.** Series slots are used in a fixed order and never cycled past 8. Status tones
  `ok / warn / serious / bad` are used only for states, always with an icon and a word (`✓ OK`, `! Watch`, `▲ Serious`,
  `✕ Act`). Heatmaps use one hue, light to dark. There is never a second y-axis.
- **Accessible.** Every chart is a `figure.zv[data-zv=<kind>]` with an SVG `role="img"` (or a labelled group) and a
  `<title>` / `<desc>`. Every chart has a data table for screen readers and a **Table** button that shows it. Marks
  take keyboard focus. The time series crosshair moves with the arrow keys and Home / End. Tooltips use `textContent`.
- **Themes.** Dark is the default. The light palette applies under `html[data-zyb-theme="light"]` or `html.org-light`.
  Tokens are `--zv-*` on `.zv` and `--zi-*` on the strip `.zin`.
- **RTL.** Under `dir="rtl"`, category axes, labels and legends mirror. Time axes stay left to right.
- **Responsive and print.** Charts redraw when their box changes by 16 px or more (ResizeObserver).
  `@media print`, `forced-colors` and `prefers-reduced-motion` are handled.
- **Class names.** Kit classes start with `zv` and strip classes with `zin`. The chrome (`zyb-dash.js`) owns `.zi`
  (icons), and `zyb-intel.js` owns `zi-*`. Do not reuse those prefixes.

## Palette (validated with the dataviz validator: CVD and normal-vision separation, contrast)

| Slot | Dark (on #13151b) | Light (on #ffffff) |
|---|---|---|
| s1 | #4f9bd8 | #01579B (brand primary) |
| s2 | #e76624 | #f47230 |
| s3 | #00a888 | #00b894 |
| s4 | #d28e05 | #f2a600 |
| s5 | #e24d8b | #ee7fac |
| s6 | #0aac23 | #008a17 |
| s7 | #9887ef | #6a4ce2 |
| s8 | #eb6263 | #ec4647 |

Status colours: good #0aac23, warn #fbb315, serious #f18a59, critical #dc3c3d. Some light slots are below 3:1 contrast
against white, so light charts always carry visible labels or the table view.

## zybViz API

Every function takes `(el, options)` and replaces the contents of `el`. Every option object accepts `title` and `desc`
for the accessible name.

```js
zybViz.kpi(el, {label, value, unit, sub, tone, delta: {prev, period, goodWhen}, spark: [..], notRead, href})
zybViz.spark(el, values, {label, tone, height})
zybViz.gauge(el, {value, max, label, sub, bands: [{to, tone}], unit})          // data-state read | not-read
zybViz.bullet(el, [{label, value, target, max, unit, tone}])
zybViz.bars(el, {categories, series: [{name, values, tone, slot}], stacked, horizontal, unit, rowHeight, onSelect})
zybViz.ranked(el, {items: [{label, value, tone}], max, unit, onSelect})
zybViz.donut(el, {items: [{label, value, tone}], centre, centreLabel, unit, size, onSelect})
zybViz.timeseries(el, {series: [{name, points: [{t, v}] | values, slot, tone}], labels, anomaly: {k}, forecast: {h},
                      annotations: [{t | i, label}], unit, step: 'day' | 'hour'})
zybViz.heatmap(el, {kind: 'week' | 'calendar', points: [{t, v}] | matrix, unit, valueLabel})
zybViz.treemap(el, {items: [{label, value, tone}], unit, onSelect})
zybViz.multiples(el, {items: [{name, values | points, unit, tone, href}], shared})
zybViz.matrix(el, {checks: [{id, label}], rows: [{label, href, cells: {id: {state, text}}}], rowHeader})
zybViz.funnel(el, {stages: [{label, value}], unit})
zybViz.empty(el, text, {notRead, title})
```

The time series exposes data attributes that tests can check. `[data-zv-band]` is the usual range (median ± k robust SD)
and `[data-zv-anomaly]` marks each unusual point. `[data-zv-cone]` and `[data-zv-forecast]` are the 80 % forecast range
and line, drawn only with 14 or more points. `[data-zv-need]` is "Forecast needs N more days of history".
`[data-zv-held]` means there is no forecast because the latest reading is unusual. `[data-zv-annotation]` marks an event.

## zybInsights: the methods and their thresholds

| Function | Method | Threshold |
|---|---|---|
| `anomalies(series, {k, floor})` | Robust z-score: (x − median) / (1.4826 · MAD). If MAD is 0, it falls back to 1.2533 · mean absolute deviation. Integer series have a floor of 1. | \|z\| ≥ 3.5; at least 8 points |
| `latest(series)` | The latest point against the points before it | at least 9 points (8 + the latest) |
| `trend(series)` | Theil-Sen slope with a Mann-Kendall test (tie-corrected variance) | p < 0.05; at least 8 points |
| `forecast(series, {h})` | Damped Holt (phi 0.9). Alpha {0.2, 0.4, 0.6, 0.8} × beta {0.05, 0.1, 0.2} is chosen by one-step error. The 80 % interval uses the damped-Holt variance. Counts never go below 0. | at least 14 points; withheld while the latest point is unusual |
| `changePoint(series)` | One mean shift by binary segmentation. It must also move the segment medians, so one spike is not reported as a shift. | t ≥ 4; at least 10 points, 4 per segment |
| `compare(now, prev, {labels, goodWhen})` | Difference per measure, ranked by its share of the total relative change | none |
| `spearman(a, b)` | Rank correlation. It always carries the caveat "Correlation is not causation". | at least 8 pairs; strong ≥ 0.7, moderate ≥ 0.4 |
| `fuse(factors)` | Weighted sum of named factors (each 0–1 times its weight), out of 100. A factor not read is left out and listed, never counted as 0. | bands: high ≥ 70, medium ≥ 40, low ≥ 15 |
| `insightsFor({name, points, goodWhen, step, window, page, unit})` | All of the above on one series. The kinds are `need`, `anomaly`, `spikes`, `trend`, `change`, `forecast`, `forecast-need`, `forecast-held` and `steady`. | as above |
| `rank(list, max)` | Needs-more items last, then by severity and score | |
| `strip(el, list, {title, max, empty, note})` | Shows the top 3 to 5 insights. Each has its severity, statement, evidence chips, window, method, "computed from your data" and a link. | |

Severity follows `goodWhen`. An unusual value in the bad direction is **high** at \|z\| ≥ 6 and **medium** otherwise.
A rising or falling trend in the bad direction is **medium**, and an unusual value in the good direction is a **note**.
When a series is short, the statement says how much more history it needs, for example "Posture: needs 6 more days of
history (3 of 9) before anything is judged." When both a significant trend and a mean shift point the same way, only
the trend is reported.

Unit tests with exact outputs are in `tests/zyb-insights.test.js`. The browser test (light, dark, RTL, keyboard,
hostile labels) is `tests/ui/zyb-viz.test.js`.

## Adding the kit to a page (checklist)

1. Load `vendor/zyb-insights.js` and `vendor/zyb-viz.js` after the page's other vendor scripts.
2. Add an empty mount (`<div id="xx-ins"></div>` for the strip, plus a card per visual). Keep every existing element,
   id and test hook, and put new `SRC` / request entries at the end.
3. Draw inside `try { … } catch (e) { console.warn(…) }`, so a failing visual never blanks the page. Mark requests the
   page handles itself as quiet (`x.zybQuiet = true`).
4. Build insights only from the page's own data and its history endpoints. Filter `steady` / `forecast` where the strip
   is crowded. Add your own items in the same shape (`{id, kind, sev, statement, evidence, method, window, page,
   computed: true}`), for example a rule-based state from the latest scan.
5. Tests in the page's Playwright test: the visual rendered, the not-read / empty state, insights on a SYNTHETIC
   history (an unusual point, a trend), and "needs more data" on a short history.

## History endpoints for the insights

| Endpoint | Role | What it gives |
|---|---|---|
| `GET /api/itam/ops-wall/history?days=1..8&step=day\|hour&metric=<id>` | viewer | The Operations Wall's 10-minute samples as means per Riyadh day or hour, for 26 measures. Counts only, `null` when there is no sample. |
| `GET /api/soc/netops/npm/history?days=1..8&step=day\|hour&metric=<id>` | viewer | The network node counts (up, warning, down or critical, not polled, interfaces at 70 % or more, managed) sampled every 10 minutes and kept 8 days, as means per Riyadh day or hour. Counts only, no node name, `null` when not sampled. |
| `GET /api/soc/netops/isp-load/history?days=1..8&step=day\|hour&metric=<id>&link=<FortiGate>/<interface>` | viewer | One ISP link (an SD-WAN member): utilisation (of the contract or the port speed), in / out Mbps, bytes from the traffic logs, latency / jitter / loss from `net_metrics` (the LAN poller, or the module's own 5-minute sampler for standalone FortiGates), as means per Riyadh day or hour; metric one of `util_pct`, `util_in_pct`, `util_out_pct`, `in_mbps`, `out_mbps`, `bytes`, `latency_ms`, `jitter_ms`, `loss_pct`. No user name, `null` when not sampled, 404 for an unknown link. |
| `GET /api/itam/servers-dashboard` → `.tiers[].trend` | viewer | Each platform tier's daily health for 30 days |
| `GET /api/itam/ciso/overview` → `.trend` | viewer | The AI CISO's daily snapshot for up to 90 days: overall posture, domains, risks, critical risks, decisions |
| `GET /api/itam/ciso/insights` → `.alerts.series` | viewer | Alerts per day for 30 days |
| `GET /api/soc/soc/overview` → `.series` | analyst | Raised and closed alerts (TP / FP / benign) for 14 days |
| `GET /api/itam/pdpl-studio/history?days=1..90` | viewer | PDPL Studio's daily snapshots: PDPL compliance %, requirements compliant / not compliant per day. Counts only, `null` on a day with no snapshot. |
| `GET /api/itam/ndmo-intel/history?days=1..90` | viewer | NDMO Studio's daily snapshots: the NDMO score and the controls not passing per day. Counts only, `null` on a day with no snapshot. |
| `GET /api/itam/itam/overview/history?days=1..90&metric=<id>` | viewer | The ITAM overview's daily snapshots: health score, assets, data quality %, open findings, priority 70+, renewals due, licences over-deployed, unlicensed products. Counts and percentages only, `null` on a day with no snapshot. |
| `GET /api/itam/mail-availability/history?days=1..90` | viewer | Mail service availability per UTC day (% of measured minutes up), measured, down minutes and outages. `null` on a day not measured. |
| `GET /api/itam/remote-work/history?days=7..90` | viewer | Per working day: people with an approved work-from-home day, requests asked, approved or waiting. Counts only (no person, no department), `null` before the first request kept. |
| `GET /api/itam/vuln-dashboard` → `.history` | viewer | The Vulnerability & Testing Dashboard's daily snapshots for 60 days: index, open critical, pillar scores |
| `GET /api/itam/dash/boards/:id` → `.widgets[].ml.history` | viewer | Each custom-dashboard widget's headline per day (a count or a share, never a record), up to 120 days |

Pages with only a "now" figure and no history show the strip's "needs more data" item. They never show an invented
trend.
