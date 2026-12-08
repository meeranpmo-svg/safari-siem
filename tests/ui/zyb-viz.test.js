// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// The shared visual kit (ui/vendor/zyb-viz.js) and the AI insights strip (ui/vendor/zyb-insights.js) in a real browser: every component
// renders in the dark look, the light look and right-to-left; each chart carries its accessible name (role, <title>, <desc>) and a data
// table; interactive marks take keyboard focus and show the same tooltip as the pointer; hostile labels stay text (textContent only);
// the time series draws the anomaly band, the marked anomaly and the forecast cone only when the history is long enough; empty and
// "not read" states say so; no console error. A fixture page built here from SYNTHETIC data (no API).
// Run: PLAYWRIGHT=/opt/node22/lib/node_modules/playwright node zyb-viz.test.js   (SHOTS=<dir> keeps a screenshot per mode)
const http = require('http'), fs = require('fs'), path = require('path');
const DASH = path.resolve(__dirname, '../../ui');
let n = 0, bad = 0; const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const HOSTILE = 'SYN <img src=x onerror="window.__xss=1">';
const PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>viz fixture</title><style>body{margin:0;padding:16px;background:#13151b;color:#e7eaf0;font:13px system-ui}'
  + 'html[data-zyb-theme="light"] body{background:#fff;color:#191919}.g{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.g>div{min-width:0;border:1px solid rgba(127,127,127,.3);border-radius:8px;padding:8px}</style>'
  + '<script src="vendor/zyb-insights.js"></script><script src="vendor/zyb-viz.js"></script></head><body><div id="ins"></div><div class="g">'
  + ['kpi', 'kpi-nr', 'spark', 'gauge', 'gauge-nr', 'bullet', 'bars-st', 'bars-gr', 'bars-v', 'ranked', 'donut', 'ts', 'ts-short', 'ts-multi', 'heat-week', 'heat-cal', 'treemap', 'multiples', 'matrix', 'funnel', 'empty', 'ts-empty']
    .map((id) => '<div><h3>' + id + '</h3><div id="' + id + '"></div></div>').join('') + '</div><script src="fixture.js"></script></body></html>';
const FIX = `(function(){var V=window.zybViz,I=window.zybInsights,$=function(i){return document.getElementById(i);},H=${JSON.stringify(HOSTILE)};
var day=86400000,t0=Date.UTC(2026,10,1),S=[];for(var i=0;i<30;i++)S.push({t:new Date(t0+i*day).toISOString().slice(0,10),v:20+(i%5)+Math.round(i/3)});S[24].v=95;
window.SEL=[];
V.kpi($('kpi'),{label:'Open alerts',value:42,delta:{prev:30,period:'vs last week',goodWhen:'down'},spark:[30,31,29,35,38,40,42],tone:'warn',sub:'synthetic',href:'soc-alerts.html'});
V.kpi($('kpi-nr'),{label:'EDR coverage',value:null,notRead:'Connect CrowdStrike Falcon to read it'});
V.spark($('spark'),[3,4,null,6,5,8,9],{label:'Spark'});
V.gauge($('gauge'),{value:72,label:'Security posture',sub:'5 of 6 domains measured'});
V.gauge($('gauge-nr'),{value:null,label:'Not measured'});
V.bullet($('bullet'),[{label:'Budget used',value:78,target:90,max:100,unit:'%'},{label:H,value:40,target:30,max:60}]);
V.bars($('bars-st'),{title:'Sites at risk',categories:['Site SYN-A',H,'Site SYN-C'],series:[{name:'At risk',values:[3,1,0],tone:'bad'},{name:'Fine',values:[10,4,7],tone:'ok'}],stacked:true,horizontal:true,onSelect:function(i,s){window.SEL.push([i,s]);}});
V.bars($('bars-gr'),{title:'CPU and memory',categories:['HV-SYN-1','HV-SYN-2'],series:[{name:'CPU %',values:[40,70]},{name:'Memory %',values:[60,90]}],horizontal:true,unit:'%'});
V.bars($('bars-v'),{title:'Alerts by day',categories:['Mon','Tue','Wed','Thu','Fri'],series:[{name:'Raised',values:[4,8,2,9,5]},{name:'Closed',values:[3,6,2,7,1]}],stacked:true});
V.ranked($('ranked'),{title:'Top rules',items:[{label:'Rule SYN-1',value:12},{label:'Rule SYN-2',value:30},{label:H,value:7}]});
V.donut($('donut'),{title:'Open by severity',items:[{label:'Critical',value:2,tone:'bad'},{label:'High',value:5,tone:'serious'},{label:'Medium',value:9,tone:'warn'},{label:'Low',value:20}],centreLabel:'open'});
V.timeseries($('ts'),{title:'Alerts per day',series:[{name:'Alerts',points:S}],anomaly:{k:3.5},forecast:{h:7},annotations:[{t:S[10].t,label:'rule change'}],step:'day'});
V.timeseries($('ts-short'),{title:'Short history',series:[{name:'Score',values:[70,71,72,73]}],anomaly:true,forecast:{h:7}});
V.timeseries($('ts-multi'),{title:'Two series',labels:['d1','d2','d3','d4','d5','d6'],series:[{name:'Raised',values:[5,6,7,6,8,9]},{name:H,values:[4,5,5,6,6,7]}]});
var W=[];for(var d=0;d<7;d++){var r=[];for(var h=0;h<24;h++)r.push(h>=8&&h<=17&&d>0&&d<5?10+h:h%7===0?null:1);W.push(r);}
V.heatmap($('heat-week'),{title:'Alerts by hour of week',matrix:W,valueLabel:'alerts'});
V.heatmap($('heat-cal'),{kind:'calendar',title:'Daily events',points:S});
V.treemap($('treemap'),{title:'Assets by kind',items:[{label:'Servers',value:40},{label:'Switches',value:25},{label:H,value:12},{label:'Phones',value:8}]});
V.multiples($('multiples'),{items:[{name:'FortiGates down',values:[0,0,1,0,2]},{name:'Endpoints at risk',values:[5,6,4,7,9]},{name:'Not read',values:[]}]});
V.matrix($('matrix'),{rowHeader:'System',checks:[{id:'up',label:'Up'},{id:'logs',label:'Logs'},{id:'patch',label:'Patched'}],rows:[{label:'FGT-SYN-01',cells:{up:{state:'ok',text:'answering'},logs:{state:'bad',text:'silent 30 h'},patch:{state:'warn',text:'one patch behind'}}},{label:H,href:'hyperv.html',cells:{up:{state:'ok'}}}]});
V.funnel($('funnel'),{stages:[{label:'Raised',value:120},{label:'Triaged',value:80},{label:'Case opened',value:12},{label:'Contained',value:9}]});
V.empty($('empty'),'Connect FortiManager to see the fleet.',{title:'Not connected',notRead:true});
V.timeseries($('ts-empty'),{title:'Nothing',series:[{name:'x',values:[null,null]}]});
var L=I.insightsFor({name:'Alerts per day',points:S,goodWhen:'down',page:'soc-overview.html',window:'30 days'}).concat(I.insightsFor({name:'Posture',values:[70,71,72]}));
L.push({id:'h',kind:'x',sev:'high',statement:H,evidence:[[H,H]],method:'synthetic',window:'1 day',page:'javascript:alert(1)',computed:true});
I.strip($('ins'),L,{max:5});
window.__done=1;})();`;
(async () => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x').pathname;
    if (u === '/dashboards/viz.html') { const m = new URL(req.url, 'http://x').searchParams.get('mode'); res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(PAGE.replace('<html lang="en">', '<html lang="en"' + (m === 'light' ? ' data-zyb-theme="light"' : m === 'rtl' ? ' dir="rtl"' : '') + '>')); }
    if (u === '/dashboards/fixture.js') { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(FIX); }
    const f = path.join(DASH, u.replace(/^\/dashboards\//, '/')); if (!f.startsWith(DASH)) { res.writeHead(403); return res.end(); }
    fs.readFile(f, (e, d) => { if (e) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : 'text/html' }); res.end(d); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { chromium } = require(process.env.PLAYWRIGHT || 'playwright'); const browser = await chromium.launch();
  const url = 'http://127.0.0.1:' + srv.address().port + '/dashboards/viz.html';
  try {
    for (const mode of ['dark', 'light', 'rtl']) {
      const errs = [], p = await browser.newPage({ viewport: { width: 1200, height: 900 } });
      p.on('pageerror', (x) => errs.push(x.message)); p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
      await p.goto(url + '?mode=' + mode); await p.waitForFunction(() => window.__done === 1); await p.waitForTimeout(150);
      const r = await p.evaluate(() => {
        const q = (s) => document.querySelector(s), A = (s) => [...document.querySelectorAll(s)];
        const svgs = A('figure.zv svg[role]');
        return {
          figs: A('[data-zv]').map((x) => x.getAttribute('data-zv')),
          svgOk: svgs.every((s) => /^(img|group)$/.test(s.getAttribute('role')) && s.querySelector('title') && s.querySelector('title').textContent && s.querySelector('desc') && s.getAttribute('aria-labelledby')),
          svgN: svgs.length, descs: svgs.filter((s) => (s.querySelector('desc').textContent || '').length > 5).length,
          tables: A('figure.zv table.zv-sr').length, toggles: A('.zv-tb').length,
          focusable: A('.zv-mark[tabindex="0"]').length,
          xss: window.__xss === undefined && !q('img[src="x"]'),
          hostileText: document.body.innerText.includes('SYN <img src=x'),
          band: !!q('#ts [data-zv-band]'), anom: A('#ts [data-zv-anomaly]').length, cone: !!q('#ts [data-zv-cone]') && !!q('#ts [data-zv-forecast]'), annot: !!q('#ts [data-zv-annotation]'),
          shortCone: !!q('#ts-short [data-zv-cone]'), shortNeed: (q('#ts-short [data-zv-need]') || {}).textContent || '',
          kpi: q('#kpi .zv-kpi').innerText, kpiHref: q('#kpi a.zv-kpi') && q('#kpi a.zv-kpi').getAttribute('href'), kpiTone: q('#kpi .zv-kpi').getAttribute('data-tone'),
          kpiDelta: (q('#kpi .zv-kd') || {}).className || '', kpiSpark: !!q('#kpi svg'),
          nr: q('#kpi-nr .zv-kpi').getAttribute('data-state') + '|' + q('#kpi-nr .zv-kpi').innerText,
          gaugeNr: q('#gauge-nr figure').getAttribute('data-state'), gaugeVal: !!q('#gauge [data-zv-value]'),
          empty: q('#empty figure').getAttribute('data-state') + '|' + q('#empty').innerText, tsEmpty: q('#ts-empty figure').getAttribute('data-zv'),
          matrix: A('#matrix td[data-state]').map((x) => x.getAttribute('data-state')).join(','), mxLink: (q('#matrix th a') || {}).getAttribute ? q('#matrix th a').getAttribute('href') : null,
          funnel: q('#funnel').innerText, legend: A('#bars-st .zv-legend li').length, mult: A('#multiples .zv-sm > *').length,
          ins: q('#ins [data-zi]') ? q('#ins').innerText : '', insItems: A('#ins li').length, insLinks: A('#ins a').map((a) => a.getAttribute('href')),
          ink: getComputedStyle(q('figure.zv')).getPropertyValue('--zv-ink').trim(), s1: getComputedStyle(q('figure.zv')).getPropertyValue('--zv-s1').trim(),
          heatCells: A('#heat-week rect').length, tree: A('#treemap .zv-mark').length,
          rtlBar: (() => { const f = q('#ranked svg'), m = f.querySelector('.zv-mark'), t = [...f.querySelectorAll('text')].find((x) => /Rule SYN-2/.test(x.textContent)); if (!m || !t) return null; return { bar: m.getBBox().x, label: t.getBBox().x }; })(),
          dir: getComputedStyle(document.body).direction,
        };
      });
      const M = mode + ': ';
      ok(['kpi', 'spark', 'gauge', 'bullet', 'bars', 'donut', 'timeseries', 'heatmap', 'treemap', 'multiples', 'matrix', 'funnel', 'empty'].every((k) => r.figs.includes(k)), M + 'every component renders: ' + [...new Set(r.figs)].join(','));
      ok(r.svgOk && r.svgN >= 14, M + 'every chart svg has a role, a <title>, a <desc> and aria-labelledby (' + r.svgN + ')');
      ok(r.descs >= 14, M + 'the descriptions read the data (' + r.descs + ')');
      ok(r.tables >= 9 && r.toggles >= 9, M + 'a data table and a Table toggle per chart (' + r.tables + ' / ' + r.toggles + ')');
      ok(r.focusable >= 20, M + 'interactive marks take keyboard focus (' + r.focusable + ')');
      ok(r.xss && r.hostileText, M + 'hostile labels stay text');
      ok(r.band && r.anom === 1 && r.cone && r.annot, M + 'time series: anomaly band, one marked anomaly, forecast cone, annotation');
      ok(!r.shortCone && /needs 10 more days/.test(r.shortNeed), M + 'no forecast on 4 points, it says what it needs: ' + r.shortNeed);
      ok(/OPEN ALERTS/i.test(r.kpi) && /42/.test(r.kpi) && /\+12 \(\+40%\) vs last week/.test(r.kpi) && r.kpiDelta.includes('down') && r.kpiSpark && r.kpiHref === 'soc-alerts.html' && r.kpiTone === 'warn', M + 'KPI tile: value, delta (worse when down is good), sparkline, tone, link: ' + r.kpi.replace(/\n/g, ' | '));
      ok(/^not-read\|/.test(r.nr) && /not read/.test(r.nr) && /Connect CrowdStrike Falcon/.test(r.nr) && !/\b0\b/.test(r.nr), M + 'KPI not read says what to connect, no zero: ' + r.nr);
      ok(r.gaugeNr === 'not-read' && r.gaugeVal, M + 'gauge: the value arc, and "not read" without one');
      ok(/^not-read\|/.test(r.empty) && /Connect FortiManager/.test(r.empty) && r.tsEmpty === 'empty', M + 'empty states say what to connect');
      ok(r.matrix === 'ok,bad,warn,ok,na,na' && r.mxLink === 'hyperv.html', M + 'status matrix: a state per cell, "not read" where missing: ' + r.matrix);
      ok(/Contained\s*9\s*75% of previous/.test(r.funnel), M + 'funnel conversion');
      ok(r.legend === 2 && r.mult === 3 && r.heatCells >= 160 && r.tree === 4, M + 'legend, small multiples, heatmap cells, treemap tiles');
      ok(/AI insights/.test(r.ins) && /computed from your data/.test(r.ins) && r.insItems >= 3 && r.insItems <= 5, M + 'the insights strip: labelled, 3-5 items (' + r.insItems + ')');
      ok(/unusual day in the window, the largest 95 on 2026-11-25/.test(r.ins) && /Method: robust z-score/.test(r.ins) && /Window: 30 days/.test(r.ins), M + 'an insight names its numbers, window and method: ' + r.ins.slice(0, 400));
      ok(r.insLinks.includes('soc-overview.html') && !r.insLinks.some((h) => /javascript/i.test(h)), M + 'insight links only to pages of the set');
      ok(errs.length === 0, M + 'no console error: ' + errs.join(' | ').slice(0, 300));
      if (mode === 'light') ok(r.ink === '#191919' && r.s1 === '#01579B', M + 'light tokens apply (' + r.ink + ', ' + r.s1 + ')');
      else ok(r.ink === '#e7eaf0' && r.s1 === '#4f9bd8', M + 'dark tokens (' + r.ink + ', ' + r.s1 + ')');
      if (mode === 'rtl') ok(r.dir === 'rtl' && r.rtlBar && r.rtlBar.label > r.rtlBar.bar, M + 'right to left: the category labels sit right of the bars ' + JSON.stringify(r.rtlBar));
      else ok(r.rtlBar && r.rtlBar.label < r.rtlBar.bar, M + 'left to right: labels left of the bars');
      // keyboard: a bar's tooltip on focus (textContent), Enter selects it
      await p.focus('#bars-st .zv-mark'); await p.waitForTimeout(50);
      const tipT = await p.evaluate(() => { const t = document.querySelector('#bars-st .zv-tip'); return t && !t.hidden ? t.innerText : ''; });
      ok(/Site SYN-A/.test(tipT) && /At risk/.test(tipT), M + 'focus shows the tooltip: ' + tipT.replace(/\n/g, ' '));
      await p.keyboard.press('Enter'); ok((await p.evaluate(() => window.SEL.length)) === 1, M + 'Enter selects the mark');
      await p.focus('#ts svg'); await p.keyboard.press('End'); const tsTip = await p.evaluate(() => { const t = document.querySelector('#ts .zv-tip'); return t && !t.hidden ? t.innerText : ''; });
      ok(/forecast/.test(tsTip), M + 'the time series crosshair moves by keyboard into the forecast: ' + tsTip.replace(/\n/g, ' '));
      await p.click('#ts .zv-tb'); ok(await p.evaluate(() => document.querySelector('#ts figure').classList.contains('zv-table-on') && document.querySelector('#ts table.zv-sr').offsetHeight > 20), M + 'the Table toggle shows the data table');
      // responsive: narrower container re-draws at its width
      await p.evaluate(() => { document.querySelector('.g').style.gridTemplateColumns = '1fr'; document.querySelector('#bars-v').parentNode.style.width = '360px'; }); await p.waitForTimeout(250);
      const vw = await p.evaluate(() => +document.querySelector('#bars-v svg').getAttribute('width'));
      ok(vw > 300 && vw <= 360, M + 'redrawn at the new width (' + vw + ')');
      if (process.env.SHOTS) await p.screenshot({ path: path.join(process.env.SHOTS, 'viz-' + mode + '.png'), fullPage: true });
      await p.close();
    }
  } catch (e) { bad++; console.log('FAIL exception', e && e.stack); }
  await browser.close(); srv.close();
  console.log((bad ? 'FAILED ' + bad + ' of ' : 'ok - all ') + n + ' checks'); process.exit(bad ? 1 : 0);
})();
