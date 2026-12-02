// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
// A SIMULATED H3C wireless controller (WX series, Comware 7 WLAN) behind the cli-helper.py request shape - SYNTHETIC outputs
// modelled on H3C's documented formats (not captured from a real WX2880X). Six APs: AP-03 down; AP-01 / AP-02 share 2.4 GHz
// channel 6 and hear each other strongly (AP-01 too loud); AP-04 2.4 GHz on channel 3; AP-05 5 GHz busy; AP-02 many weak
// clients; a rogue radio. Client rows carry synthetic MACs / IPs / user names so the tests prove none of them is kept.
// Config lines change the simulated radios and service templates, so verification and rollback can be exercised.
const XSS = '<img src=x onerror="window.__xss=1">';
function fakeWx(o = {}) {
  const S = { fail: null, override: {}, psk: {}, configs: [] };
  const aps = [['AP-01', 'R/M', 'WA6320', '10.20.30.11', 'lobby'], ['AP-02', 'R/M', 'WA6320', '10.20.30.12', 'lobby'], ['AP-03', 'I', 'WA6320', '10.20.30.13', 'office'],
    ['AP-04', 'R/M', 'WA6338', '10.20.30.14', 'office'], ['AP-05', 'R/M', 'WA6338', '10.20.30.15', 'office'], ['AP-06', 'R/M', 'WA6320', '10.20.30.16', 'store']];
  if (o.xss) aps[5][0] = 'AP-06';   // AP names are identifiers on the controller; the hostile text goes in the SSID instead
  // [ap, rid, band, state, channel, width, power, clients, util, noise, retry]
  const radios = [['AP-01', 1, '5GHz', 'Up', 36, 80, 17, 8, 35, -95, 6], ['AP-01', 2, '2.4GHz', 'Up', 6, 20, 20, 6, 48, -92, 9],
    ['AP-02', 1, '5GHz', 'Up', 44, 80, 17, 5, 30, -95, 5], ['AP-02', 2, '2.4GHz', 'Up', 6, 20, 14, 9, 55, -91, 12],
    ['AP-04', 1, '5GHz', 'Up', 52, 80, 17, 10, 40, -94, 7], ['AP-04', 2, '2.4GHz', 'Up', 3, 20, 17, 4, 40, -90, 8],
    ['AP-05', 1, '5GHz', 'Up', 149, 80, 18, 30, 82, -93, 14], ['AP-05', 2, '2.4GHz', 'Up', 11, 20, 17, 3, 25, -92, 5],
    ['AP-06', 1, '5GHz', 'Up', 157, 40, 17, 2, 10, -96, 3], ['AP-06', 2, '2.4GHz', 'Down', 1, 20, 17, 0, 0, -97, 0]];
  const tpl = { staff: { ssid: o.xss ? 'Safari-Staff ' + XSS : 'Safari-Staff', vlan: 30, on: true, akm: 'PSK', bn: false }, guest: { ssid: 'Safari-Guest', vlan: 40, on: true, akm: 'PSK', bn: false } };
  // [reporter, rid, neighbor, bssid, channel, rssi, type]
  const nbr = [['AP-01', 2, 'AP-02', '7848-59f4-0021', 6, -60, 'managed'], ['AP-02', 2, 'AP-01', '7848-59f4-0011', 6, -55, 'managed'],
    ['AP-01', 1, 'AP-02', '7848-59f4-0020', 44, -66, 'managed'], ['AP-02', 1, 'AP-01', '7848-59f4-0010', 36, -64, 'managed'],
    ['AP-04', 2, 'AP-05', '7848-59f4-0051', 11, -72, 'managed'], ['AP-05', 2, 'AP-04', '7848-59f4-0041', 3, -71, 'managed'],
    ['AP-04', 2, '-', 'c8d3-ffff-0001', 11, -63, 'rogue']];
  const pad = (v, n) => String(v).padEnd(n);
  const clientsOut = () => {
    const rows = []; let k = 0;
    const add = (ap, rid, ssid, rssi, mode) => { k++; rows.push([`MAC address                         : 0a1b-2c3d-${String(k).padStart(4, '0')}`, `IPv4 address                        : 10.30.0.${k}`, `User name                           : user${k}.syn`,
      `AP name                             : ${ap}`, `Radio ID                            : ${rid}`, `SSID                                : ${ssid}`, `RSSI                                : ${rssi}`, `Rx/Tx rate                          : 54/72 Mbps`, `Wireless mode                       : ${mode}`].join('\n')); };
    for (let i = 0; i < 6; i++) add('AP-02', 2, 'Safari-Staff', i < 4 ? 10 : 30, '802.11n(2.4GHz)');   // 4 of 6 weak
    for (let i = 0; i < 4; i++) add('AP-01', 2, 'Safari-Guest', 32, '802.11n(2.4GHz)');
    for (let i = 0; i < 3; i++) add('AP-05', 1, 'Safari-Staff', 40, '802.11ac');
    for (let i = 0; i < 2; i++) add('AP-04', 2, 'Safari-Guest', 28, '802.11ax(2.4GHz)');
    rows.push(['MAC address                         : 0a1b-2c3d-9999', 'User name                           : nora.syn', 'AP name                             : AP-04', 'Radio ID                            : 2', 'SSID                                : Safari-Staff', 'RSSI                                : 25', 'Wireless mode                       : 802.11n(2.4GHz)'].join('\n'));
    return rows.join('\n\n');
  };
  const out = (c) => {
    if (S.override[c] !== undefined) return S.override[c];
    if (c === 'display wlan ap all') return 'Total number of APs: 6\nTotal number of connected APs: 5\n\n                                 AP information\n State : I = Idle,      J  = Join,     JA = JoinAck,     IL = ImageLoad\n         C = Config,    DC = DataCheck, R  = Run,  M = Master,  B = Backup\n\n'
      + 'AP name                       APID  State Model           Serial ID                 Group\n' + aps.map((a, i) => pad(a[0], 30) + pad(i + 1, 6) + pad(a[1], 6) + pad(a[2], 16) + pad('219801A28N8193E0000' + (i + 1), 26) + a[4]).join('\n');
    if (c === 'display wlan ap all address') return 'AP name                       IP address      MAC address\n' + aps.map((a, i) => pad(a[0], 30) + pad(a[3], 16) + '7848-59f4-00' + (i + 1) + '0').join('\n');
    if (c === 'display wlan ap all radio') return 'AP name        RID  Band     State  Channel  BW   Power  Clients  Util  Noise  Retry\n' + radios.map((r) => [pad(r[0], 15), pad(r[1], 5), pad(r[2], 9), pad(r[3], 7), pad(r[4], 9), pad(r[5], 5), pad(r[6], 7), pad(r[7], 9), pad(r[8], 6), pad(r[9], 7), r[10]].join('')).join('\n');
    if (c === 'display wlan client verbose') return clientsOut();
    if (c === 'display wlan service-template verbose') return Object.entries(tpl).map(([n, t]) => [`Service template name     : ${n}`, `SSID                      : ${t.ssid}`, `VLAN ID                   : ${t.vlan}`, `Service template status   : ${t.on ? 'Enabled' : 'Disabled'}`, `AKM mode                  : ${t.akm}`, `Band navigation           : ${t.bn ? 'Enabled' : 'Disabled'}`, 'Pre-shared key            : cipher $c$3$SYNTHETICCIPHER=='].join('\n')).join('\n\n');
    if (c === 'display wlan ap-neighbor all') return 'AP name        RID  Neighbor AP    BSSID            Channel  RSSI  Type\n' + nbr.map((n) => [pad(n[0], 15), pad(n[1], 5), pad(n[2], 15), pad(n[3], 17), pad(n[4], 9), pad(n[5], 6), n[6]].join('')).join('\n');
    if (c === 'display wlan rrm-history ap all') return '% Unrecognized command found at \'^\' position.';
    // software versions (patch management) - SYNTHETIC, modelled on the documented Comware 7 layout, not a captured WX2880X read
    if (c === 'display version') return 'H3C Comware Software, Version 7.1.064, Release 5447P03\nCopyright (c) 2004-2026 New H3C Technologies Co., Ltd. All rights reserved.\nH3C WX2880X uptime is 0 weeks, 3 days, 4 hours, 12 minutes\nLast reboot reason : User reboot\n';
    if (c === 'display wlan ap all verbose') return aps.map((a, i) => [`AP name                             : ${a[0]}`, `AP ID                               : ${i + 1}`, `AP group name                       : ${a[4]}`, `State                               : ${a[1] === 'I' ? 'Idle' : 'Run'}`,
      `Model                               : ${a[2]}`, 'Hardware version                    : Ver.A', `Software version                    : ${a[2] === 'WA6338' ? 'E2470P01' : 'E2448P02'}`, 'Boot version                        : 7.1.064'].join('\n')).join('\n\n');
    if (c === 'display current-configuration') return '#\n sysname WX2880X-SYN\n#\nwlan service-template staff\n ssid Safari-Staff\n preshared-key pass-phrase cipher $c$3$SYNTHETICCIPHER==\n#\nreturn';
    return '';
  };
  const fn = async (req) => {
    if (req.op === 'version') return { ok: true, netmiko: '4', paramiko: '3', python: '3' };
    if (req.op === 'hostkey') return { ok: true, type: 'ssh-rsa', key: 'AAAAWX', fingerprint: 'SHA256:wx2880x' };
    if (req.op === 'run' && S.fail) return { ok: false, kind: 'auth', error: S.fail };
    if (req.op === 'run') return { ok: true, prompt: '<WX2880X-SYN>', results: req.commands.map((c) => ({ command: c, output: out(c) })) };
    if (req.op === 'save') return { ok: true, output: 'save force: done' };
    if (req.op === 'config') {
      S.configs.push(req.lines.slice());
      let ap = null, rid = null, t = null;
      for (const l of req.lines) {
        let m;
        if ((m = /^wlan ap (\S+)$/.exec(l))) { ap = m[1]; rid = null; t = null; }
        else if ((m = /^ radio (\d)$/.exec(l))) rid = +m[1];
        else if ((m = /^wlan service-template (\S+)$/.exec(l))) { t = tpl[m[1]]; ap = null; }
        else if (l === 'quit' || l === ' quit') { if (rid != null) rid = null; else { ap = null; t = null; } }
        else if (ap && rid != null) { const r = radios.find((x) => x[0] === ap && x[1] === rid); if (!r) continue;
          if ((m = /^  channel (\d+)$/.exec(l))) r[4] = +m[1]; else if ((m = /^  max-power (\d+)$/.exec(l))) r[6] = +m[1]; else if ((m = /^  channel band-width (\d+)$/.exec(l))) r[5] = +m[1];
          else if (l === '  radio enable') r[3] = 'Up'; else if (l === '  undo radio enable') r[3] = 'Down'; }
        else if (t) { if ((m = /^ ssid (.+)$/.exec(l))) t.ssid = m[1]; else if ((m = /^ vlan (\d+)$/.exec(l))) t.vlan = +m[1]; else if (l === ' service-template enable') t.on = true; else if (l === ' undo service-template enable') t.on = false;
          else if (l === ' band-navigation enable') t.bn = true; else if (l === ' undo band-navigation enable') t.bn = false; else if ((m = /^ preshared-key pass-phrase simple (\S+)$/.exec(l))) S.psk.last = m[1]; }
      }
      return { ok: true, output: '[WX2880X-SYN]' + req.lines.join('\n') };
    }
    return { ok: false, kind: 'input', error: 'unknown op' };
  };
  return { fn, S, radios, tpl, aps, nbr, out };
}
// a tiny valid PNG (1 x 1)
const PNG = Buffer.from('89504e470d0a1a0a0000000d4948445200000320000002580806000000' + '0'.repeat(40), 'hex');
module.exports = { fakeWx, PNG, XSS };
