// Copyright (c) 2026 Zyberon Information Technology. All rights reserved. Proprietary and confidential - see LICENSE.
'use strict';
/*
 * FortiGate set-up commands for the Integration Hub (pure; the route is in fmg-routes.js):
 *   fortigateCommands({ siemIp, syslogPort, netflowPort, sflowPort, sourceIp, fleet }) → { syslog, netflow, netflow_old, sflow, sflow_old,
 *     interfaces, rollback_syslog, rollback_netflow, rollback_sflow, check, notes }
 * Syslog goes to syslogd2 over TCP ("reliable") so an existing syslog destination (e.g. NewEvol during the parallel run) is left as
 * it is; flows: NetFlow v9 is recommended on a FortiGate (sFlow only samples traffic the CPU handles - offloaded traffic is not
 * seen), sFlow is given as the alternative; each in the FortiOS 7.2+ form (a collectors table) and the older single-collector form.
 * Only checked values are filled in (an IPv4 address, a port); everything else stays a placeholder. Nothing is sent to a device.
 */
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const port = (v, d) => (Number.isInteger(+v) && +v > 0 && +v < 65536 ? +v : d);

function fortigateCommands({ siemIp, syslogPort, netflowPort, sflowPort, sourceIp, fleet } = {}) {
  const siem = IPV4.test(String(siemIp || '')) ? siemIp : '<SIEM_IP>', src = !fleet && IPV4.test(String(sourceIp || '')) ? sourceIp : null;
  const sp = port(syslogPort, 5514), np = port(netflowPort, 2055), fp = port(sflowPort, 6343), srcLine = (ind) => (src ? [ind + 'set source-ip ' + src] : []);
  const syslog = ['config log syslogd2 setting', '    set status enable', '    set server "' + siem + '"', '    set mode reliable', '    set port ' + sp, '    set facility local7']
    .concat(srcLine('    '), ['    set format default', 'end', 'config log syslogd2 filter', '    set severity information', '    set forward-traffic enable', '    set local-traffic disable', '    set anomaly enable', 'end']);
  const netflow = ['config system netflow', '    config collectors', '        edit 1', '            set collector-ip ' + siem, '            set collector-port ' + np].concat(srcLine('            '), ['        next', '    end', '    set active-flow-timeout 60', '    set inactive-flow-timeout 15', 'end']);
  const netflow_old = ['config system netflow', '    set collector-ip ' + siem, '    set collector-port ' + np].concat(srcLine('    '), ['    set active-flow-timeout 60', '    set inactive-flow-timeout 15', 'end']);
  const sflow = ['config system sflow', '    config collectors', '        edit 1', '            set collector-ip ' + siem, '            set collector-port ' + fp].concat(srcLine('            '), ['        next', '    end', 'end']);
  const sflow_old = ['config system sflow', '    set collector-ip ' + siem, '    set collector-port ' + fp].concat(srcLine('    '), ['end']);
  const interfaces = { netflow: ['config system interface', '    edit "<WAN_PORT>"', '        set netflow-sampler both', '    next', '    edit "<LAN_PORT>"', '        set netflow-sampler both', '    next', 'end'],
    sflow: ['config system interface', '    edit "<WAN_PORT>"', '        set sflow-sampler enable', '        set sample-rate 2000', '        set sample-direction both', '        set polling-interval 20', '    next', 'end'] };
  const rollback_syslog = ['config log syslogd2 setting', '    set status disable', 'end'];
  const rollback_netflow = ['config system interface', '    edit "<WAN_PORT>"', '        unset netflow-sampler', '    next', '    edit "<LAN_PORT>"', '        unset netflow-sampler', '    next', 'end', 'config system netflow', '    config collectors', '        delete 1', '    end', 'end'];
  const rollback_sflow = ['config system interface', '    edit "<WAN_PORT>"', '        set sflow-sampler disable', '    next', 'end', 'config system sflow', '    config collectors', '        delete 1', '    end', 'end'];
  const check = ['show log syslogd setting', 'show log syslogd2 setting', 'diagnose log test', 'show system netflow', 'show system sflow', 'get system status'];
  const notes = [
    'Syslog goes to ' + siem + ' TCP ' + sp + ' through syslogd2 - an existing syslog destination (show log syslogd setting, e.g. NewEvol) is left as it is. If syslogd2 is already used, use syslogd3 (or syslogd4) instead, the same lines.',
    'Flows: NetFlow v9 to UDP ' + np + ' is recommended on a FortiGate; sFlow (UDP ' + fp + ') only samples traffic the CPU handles - traffic offloaded to the NP / SoC is not seen. Verify on your model and FortiOS version.',
    'FortiOS 7.2 and later take the "config collectors" form; older versions the single collector-ip form (both given) - "get system status" shows the version.',
    'Replace <WAN_PORT> / <LAN_PORT> with the interface names (show system interface) - sample the internet and the main internal interfaces.',
    src ? 'source-ip ' + src + ': the FortiGate\'s address the SIEM knows it by (needed when the logs leave by another interface, e.g. over a VPN).' : fleet ? 'Through FortiManager: put the lines in a CLI template (Device Manager → Provisioning Templates → CLI Templates) and install it on the FortiGates - leave source-ip out of a shared template, or set it per device.' : 'Add "set source-ip <the FortiGate\'s address>" when the logs leave by another interface (e.g. over a VPN).',
    siem === '<SIEM_IP>' ? 'Replace <SIEM_IP> with the SIEM server\'s address as the FortiGate sees it.' : '',
  ].filter(Boolean);
  return { siem_ip: siem, syslog_port: sp, netflow_port: np, sflow_port: fp, syslog, netflow, netflow_old, sflow, sflow_old, interfaces, rollback_syslog, rollback_netflow, rollback_sflow, check, notes };
}

module.exports = { fortigateCommands };
