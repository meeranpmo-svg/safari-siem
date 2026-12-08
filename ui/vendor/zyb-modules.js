// Copyright (c) 2026 Citynet Work and Zyberon Information Technology, Saudi Arabia. All rights reserved. Proprietary and confidential - see LICENSE.
/* zyb-modules.js - the module subscription for every page: the portal's own views AND the platform pages (zyb-nav.js).
 * The organisation's choice is the one the portal Admin Panel saves in the sign-in service (/auth/org, admin-only writes there,
 * audited there); Platform Admin -> Modules & Solutions (solution-admin.html) edits the same record. Until an administrator
 * saves a choice every module is on. Operators and viewers see only the subscribed modules: other pages leave every menu,
 * search and the home page, and opening one directly says why. Administrators keep everything.
 * This is visibility (what an organisation bought), not a security boundary: roles and the back ends still decide who may do what.
 *   CAT        the module catalogue: the portal Admin Panel's modules (same ids) + the modules only the platform has
 *   AREA/PAGE  which module each platform page belongs to: its area's module, unless the page names another
 *   SOLUTIONS  ready-made selections (editions and solutions); prerequisites are added automatically
 * Loaded after zyb-nav.js by zyb-dash.js (platform pages) and zyb-menu.js (portal pages). */
(function () {
  'use strict';
  if (window.ZybModules) return;
  var CAT = [["core-dash","Command Center","Dashboards & command center","Home, executive, CIO / CISO and infrastructure dashboards, live status and alerts",["home","command","ciso","ciodash","cisodash","infradash","posture","status","alerts","managed","wall","noc","npm"],{"core":true}],["core-admin","Reports & Administration","Administration & reporting","Admin panel, users and roles, audit log, reports, notifications, integrations, system health",["adminpanel","dash-rep","repcenter","notify","slapolicy","integrations","rbac","auditlog","syshealth","rules","support","logarchive","configure"],{"core":true}],["ai-assist","AI & Automation","AI analysts","AI Team, AI SOC analyst and AIOps",["aiteam","aisoc","aiops"],{"sku":"ai"}],["ai-agents","AI & Automation","Autonomous agents & Autopilot","AI agents that propose and carry out work within guardrails and approvals",["agents","agentops","autopilot"],{"sku":"ai","requires":["ai-guard"]}],["ai-soar","AI & Automation","SOAR & approvals","Response playbooks and the approval queue",["soar","approvals"],{"sku":"ai","requires":["ai-guard","siem-core"]}],["ai-guard","AI & Automation","Guardrails","The safety rules every automation obeys",["guardrails"],{"sku":"ai"}],["ai-twin","AI & Automation","Digital twin","Live model of the estate with blast-radius analysis",["twin"],{"sku":"ai"}],["siem-core","Security Operations (SOC)","SIEM & SOC","Log collection and correlation, alarms, detection rules, ATT&CK, SOC performance",["dash-soc","socoverview","alarms","siemlive","wazuh","soc","security","alarmrules","attack","attacks","socops","logs","soc-dashboard","soc-search","soc-alerts","soc-cases","soc-rules","soc-sources"],{"sku":"siem"}],["siem-detect","Security Operations (SOC)","Detection Studio & threat hunting","Plan, build, test and deploy detections; hunt for threats",["detstudio","hunt"],{"sku":"siem","requires":["siem-core"]}],["ueba","Security Operations (SOC)","User & entity behaviour analytics (UEBA)","Behaviour baselines for users, hosts, service accounts and AI agents; deviations scored and explained before damage is done",["soc-ueba","soc-ueba-entity","soc-ueba-findings","soc-ueba-settings"],{"sku":"siem","requires":["siem-core"]}],["dataopt","Security Operations (SOC)","Data optimizer (telemetry pipelines)","Filter, sample, trim and route log data at the relay or centrally to cut SIEM cost without blind spots",["dataopt-overview","dataopt-pipelines","dataopt-drops","dataopt-destinations","dataopt-settings"],{"sku":"siem","requires":["siem-core"]}],["incidents","Incidents & Threats","Incident response","Incidents, response workflow and cases",["ir","incidents"],{"sku":"siem","requires":["siem-core"]}],["dfir","Incidents & Threats","Digital forensics (DFIR)","Forensic case work, evidence and chain of custody",["forensics"],{"sku":"siem","requires":["incidents"]}],["ti","Incidents & Threats","Threat intelligence & brand protection","IOC feeds, exploited vulnerabilities, brand and domain monitoring",["ti","brandprot"],{"sku":"siem"}],["tiwatch","Incidents & Threats","Vulnerability & threat watch","Worldwide advisories and attack campaigns matched to your estate within minutes, with the vendor fix",["tiw-overview","tiw-exposures","tiw-advisories","tiw-threats","tiw-iocs","tiw-sightings","tiw-sources","tiw-settings"],{"sku":"siem"}],["darkweb","Incidents & Threats","Dark-web exposure monitoring","Leaked staff credentials, brand mentions and look-alike domains from legitimate providers",["tiw-darkweb"],{"sku":"siem","requires":["tiwatch"]}],["brandintel","Incidents & Threats","Brand protection (Cyble)","Cyble brand findings — phishing and fake domains, social and executive impersonation, rogue apps, counterfeit listings, dark-web mentions — with approved takedowns tracked to closure",["bri-perimeter","bri-overview","bri-findings","bri-campaigns","bri-takedowns","bri-settings"],{"sku":"siem"}],["insider","Incidents & Threats","Insider risk & rogue devices","Behavioural insider-risk model and rogue-device detection",["irm","rogue"],{"sku":"siem"}],["email","Incidents & Threats","E-mail & phishing analysis","Suspicious e-mail analysis",["emailanalysis"],{"sku":"siem"}],["identity","Identity & Data Protection","Identity & sign-in","Sign-in analysis, MFA coverage, Microsoft 365 security",["signin","m365sec","msauto"],{"sku":"siem"}],["pam","Identity & Data Protection","Privileged access (PAM)","Privileged accounts, activity and access reviews",["pam"],{"sku":"siem","requires":["identity"]}],["dataprot","Identity & Data Protection","Data protection","SharePoint / OneDrive activity, data discovery and classification",["spo","datagov"],{"sku":"grc"}],["awareness","Identity & Data Protection","Security awareness","Phishing simulation and awareness",["phishsim","awareness"],{"sku":"siem"}],["pt-vapt","Vulnerability & Testing","Vulnerability scanning (VAPT)","Network and host vulnerability scanning",["dash-vuln","vapt","ptreport"],{"sku":"test","kind":"test"}],["pt-infra","Vulnerability & Testing","Infrastructure penetration testing","External, internal, wireless and red / purple team engagements",["pentest"],{"sku":"test","requires":["pt-vapt"],"kind":"test"}],["pt-app","Vulnerability & Testing","Application penetration testing","Web applications and APIs",["apppt","appsec","webapi"],{"sku":"test","requires":["pt-vapt"],"kind":"test"}],["asm","Vulnerability & Testing","Attack surface management","Every internal and external asset, change detection, blind spots, shadow IT, subdomain takeover and leaked credentials",["asm","asm-overview","asm-assets","asm-map","asm-issues","asm-seeds","asm-settings","asm-deface"],{"sku":"test","kind":"test"}],["sca","Vulnerability & Testing","Software supply chain","Dependencies and transitive packages checked for vulnerabilities, malicious packages, end-of-life frameworks and licence risk; SBOM export",["sca"],{"sku":"test","kind":"test"}],["pt-mobile","Vulnerability & Testing","Mobile application testing","iOS and Android apps to OWASP MASVS",["mobile"],{"sku":"test","kind":"test"}],["pt-live","Vulnerability & Testing","Live scan & attack simulation","On-demand scans and breach-and-attack simulation",["scanlive"],{"sku":"test","requires":["pt-vapt"],"kind":"test"}],["pt-assure","Vulnerability & Testing","Security assurance","Evidence that controls work: scans, tests and validation together",["assurance"],{"sku":"test","requires":["pt-vapt"],"kind":"test"}],["grc-core","Compliance","Compliance matrix (required for every framework)","Compliance overview, framework library, crosswalk, controls, control validation, evidence chain, gap analysis, control alignment, maturity and roadmaps",["dash-grc","grc","fwlib","crosswalk","controls","validation","contcomp","chain","gapall","compmat","ctlalign","maturity","roadmap","implplan"],{"sku":"grc"}],["grc-ai","Compliance","AI GRC assistant","AI-assisted assessments, gap analysis, policy drafting, regulatory change and reports, approved by people",["grcai-home","grcai-assess","grcai-gaps","grcai-policy","grcai-regchange","grcai-reports","grcai-settings"],{"sku":"grc","requires":["grc-core"]}],["fw-cst","Compliance","CST CRF","Communications, Space & Technology Commission cybersecurity regulatory framework",["audit"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["fw-ecc","Compliance","NCA ECC","National Cybersecurity Authority Essential Cybersecurity Controls",["ecc"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["fw-pdpl","Compliance","PDPL","Personal Data Protection Law",["pdpl"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["fw-iso","Compliance","ISO/IEC 27001","Information security management system",["iso"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["fw-aramco","Compliance","Aramco CCC","Saudi Aramco third-party cybersecurity requirements",["aramco"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["fw-sama","Compliance","SAMA CSF","SAMA Cyber Security Framework",["sama","sama-validation"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["fw-ia","Compliance","IA framework","Insurance Authority requirements",["iafw"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["fw-ndmo","Compliance","NDMO","National Data Management Office data governance standards",["ndmo"],{"sku":"grc","requires":["grc-core"],"kind":"fw"}],["risk","Risk & Governance","Risk management","Risk register, risk assessment, integrated risk and GRC register",["grcreg","archer","risk","riskan","irmhub"],{"sku":"grc"}],["itaudit","Risk & Governance","IT audit","Audit universe, annual audit plan, engagements, findings and follow-up",["itaudit"],{"sku":"grc","requires":["risk"]}],["policy","Risk & Governance","Policies, evidence & RACI","Policy library, documents and evidence, chain of custody, roles and RACI",["policies","policymgmt","docs","custody","roles"],{"sku":"grc"}],["regchange","Risk & Governance","Regulatory change","Track new and changed regulations and their impact",["regchange"],{"sku":"grc"}],["aigov","Risk & Governance","AI governance","AI systems inventory and SDAIA AI ethics principles",["aigov"],{"sku":"grc"}],["bcm","Risk & Governance","Business continuity","Continuity plans, DR readiness and replication",["bcm","repl"],{"sku":"grc"}],["net-mon","Network","Network performance monitoring","Network control center, performance, traffic, WAN, ISP and maps",["dash-net","netctl","npmmon","nocmon","netperf","traffic","isp","sdwan","branchnet","browsing","topology","map"],{"sku":"ops"}],["nac","Network","Network access control","Posture-based admission and device & app detection",["nac","discovery"],{"sku":"ops","requires":["net-mon"]}],["net-dev","Network","Firewall, switching & wireless","Firewall, switches, port mapping, Wi-Fi and VoIP",["firewall","switches","portmap","wireless","voip"],{"sku":"ops","requires":["net-mon"]}],["ipam","Network","IP address management","Sites, subnets and every address, user / device tracking",["ipam","udt"],{"sku":"ops"}],["cisco-upd","Network","Cisco update manager","Cisco inventory, security advisories and upgrade plans with approval and maintenance windows",["upd-overview","upd-inventory","upd-advisories","upd-plans","upd-policy","upd-connections"],{"sku":"ops"}],["uc","Network","AI UC engineer (Cisco collaboration)","Cisco call control health and configuration review; changes proposed by AI and carried out only after approval",["uc-agent","uc-plans","uc-settings"],{"sku":"ai"}],["ncm","Network","Configuration & firmware management","Configuration backup and drift, OS and firmware upgrades, change log",["ncm","fwupgrade","changelog"],{"sku":"ops","requires":["net-mon"]}],["srv","Servers & Cloud","Server & application monitoring","Servers, virtualisation, cloud, applications and IT operations",["dash-srv","sam","servers","node","virtualization","cloudsrv","apps","scm","itops","vps"],{"sku":"ops"}],["infra-auto","Servers & Cloud","Infrastructure automation","Host, network and database checks, incidents and runbooks proposed by AI and approved by people",["infra-overview","infra-hosts","infra-network","infra-db","infra-incidents","infra-settings"],{"sku":"ops"}],["backup","Servers & Cloud","Backup & recovery","Backup job health, coverage gaps, RPO and 3-2-1-1-0 checks, restore tests, and scheduled encrypted backups of the platform itself",["bkp-overview","bkp-jobs","bkp-coverage","bkp-restore","bkp-platform","bkp-settings"],{"sku":"ops"}],["db","Servers & Cloud","Database performance","Database monitoring and AI tuning",["databases","dbperf"],{"sku":"ops","requires":["srv"]}],["mail","Servers & Cloud","AD & Exchange management","Active Directory and on-premises Exchange",["adex","exchmgmt"],{"sku":"ops"}],["itam","Assets & Licences","IT asset management & CMDB","Discovery, inventory, CMDB and dependencies",["itam","assets","assetreg","netinv"],{"sku":"itam"}],["licence","Assets & Licences","Licences, renewals & cost","Renewals, cost optimisation and budgets",["renewals","costopt","budget"],{"sku":"itam","requires":["itam"]}],["facilities","Facilities & Devices","Facilities & devices","Printers, CCTV, door access, UPS and devices",["dash-fac","printers","cctv","cctvlive","door","ups","devices","locations"],{"sku":"ops"}],["print","Facilities & Devices","Print management","Printer fleet, supplies and reorders, alerts, usage and cost, print security",["print-overview","print-fleet","print-supplies","print-alerts","print-usage","print-security","print-settings"],{"sku":"ops"}],["m365","Microsoft 365 & Users","Microsoft 365 & users","Microsoft 365, user management and device management",["dash-m365","m365","users","intune","browserctl"],{"sku":"ops"}],["itsm","IT Service Management","IT service management (ITSM)","Service desk: incidents, service requests, problems and changes with ITIL SLAs and AI assignment. Edit = Technician (take, work and resolve tickets, draft change plans); Approve = Manager (CAB approve/reject changes, plus edit).",["itsm","tickets","servicedesk"],{"sku":"itsm"}],["hr-onboard","IT Service Management","HR onboarding","Joiner requests from HR: accounts created by policy and credentials delivered securely",["onboard"],{"sku":"itsm","requires":["itsm"]}],["patch","IT Service Management","Patch management","Missing patches, deployment rings, maintenance windows, approvals and patch SLAs",["patchmgr"],{"sku":"ops"}],["audit-assure","Risk & Governance","Audit & assurance","NCA IT Audit, AI auditors, continuous control monitoring, audit command center and the technical audits (Active Directory, network configuration, databases, applications)",[],{"sku":"grc","requires":["itaudit"]}],["endpoint","Incidents & Threats","Endpoint & web security","Kaspersky and Zscaler engineers: endpoint protection coverage and web security posture",[],{"sku":"siem"}],["hardening","Vulnerability & Testing","Secure configuration (hardening)","CIS / SAMA baseline hardening of servers, databases, Active Directory and Exchange from read-only snapshots",[],{"sku":"test","kind":"test"}],["pki","Network","Certificates (PKI)","Certificate discovery, expiry risk, renewal and installation with approval",[],{"sku":"ops"}],["desktops","IT Service Management","User desktops & endpoint support","Desktops by branch, end-user devices, remote support and the AI desktop engineer",[],{"sku":"ops"}],["apps","Servers & Cloud","Applications & performance (APM)","Applications, business services, web servers and APIs, application route maps and the AI application manager",[],{"sku":"ops","requires":["srv"]}]];
  var SKU = {"ops": "IT Operations & Monitoring", "siem": "SIEM & SOC", "itsm": "IT Service Management", "itam": "IT Asset Management & CMDB", "grc": "GRC & Compliance Automation", "ai": "Private AI & Autonomous Agents", "test": "Security Testing"};
  var AREA = {"cmd": "core-dash", "soc": "siem-core", "pt": "pt-vapt", "eps": "email", "usr": "m365", "net": "net-mon", "srv": "srv", "stor": "backup", "db": "db", "eud": "desktops", "app": "apps", "ast": "itam", "grc": "grc-core", "cmp": "grc-core", "pdpl": "fw-pdpl", "aud": "audit-assure", "ai": "ai-assist", "adm": "core-admin"};
  var PAGE = {"aramco-ccc": "fw-aramco", "cucm": "uc", "service-agreement": "core-admin", "report-center": "core-admin", "notify-center": "core-admin", "soc-hunt": "siem-detect", "soc-ueba": "ueba", "insider-risk": "insider", "soc-ti": "ti", "soc-intel": "ti", "device-config": "ncm", "detection-validation": "siem-detect", "dfir": "dfir", "mobile-test": "pt-mobile", "live-scan": "pt-live", "appsec": "pt-app", "apppt": "pt-app", "pentest": "pt-infra", "dlp": "dataprot", "dlp-center": "dataprot", "phishing-simulation": "awareness", "exchange-servers": "mail", "exchange-admin": "mail", "ai-ksc-engineer": "endpoint", "ai-zscaler-engineer": "endpoint", "ad-exchange": "mail", "exchange-hybrid": "mail", "access-reviews": "pam", "privileged-access": "pam", "nhi": "identity", "hardening": "hardening", "network-discovery": "itam", "discovery-studio": "itam", "scope-studio": "itam", "network-access": "nac", "domains": "ti", "brand-protection": "brandintel", "certificates": "pki", "switch-port-map": "net-dev", "network-map": "net-dev", "rogue-detection": "net-dev", "cisco-network": "net-dev", "wireless": "net-dev", "network-onboarding": "net-dev", "network-engineer": "net-dev", "network-connectivity": "net-dev", "remote-console": "pam", "oracle-licences": "licence", "app-route-map": "apps", "desktop-patches": "patch", "manageengine": "itsm", "hr-onboarding": "hr-onboard", "hr-offboarding": "hr-onboard", "hr-movers": "hr-onboard", "browsing-monitor": "net-mon", "support-contracts": "licence", "lifecycle-studio": "licence", "lifecycle": "licence", "cost-studio": "licence", "budget": "licence", "cost-optimization": "licence", "roles-raci": "policy", "grc-policies": "policy", "compliance-docs": "policy", "evidence-custody": "policy", "risk-assess": "risk", "risk-studio": "risk", "grc-register": "risk", "ai-grc-consultant": "grc-ai", "sama-siem": "fw-sama", "sama-compliance": "fw-sama", "ecc-studio": "fw-ecc", "nca-ecc": "fw-ecc", "ia-resilience": "fw-ia", "bcm-matrix": "bcm", "ai-governance": "aigov", "sama-it-audit": "fw-sama", "sama-ia": "fw-sama", "sama-audit": "fw-sama", "iso-lifecycle": "fw-iso", "iso27001": "fw-iso", "compliance-assistant": "grc-ai", "it-audit": "itaudit", "internal-audit-team": "itaudit", "audit-team": "itaudit", "cyber-audit-team": "itaudit", "audit-log": "core-admin", "licence-audit": "licence", "software-piracy": "itam", "solution-admin": "core-admin", "soc-response": "incidents", "incident-response": "incidents", "printers": "print", "uc": "uc", "voice-troubleshoot": "uc", "ndmo-studio": "fw-ndmo", "ndmo": "fw-ndmo", "m365-ad-audit": "m365", "email-ad-command": "m365", "email-signatures": "m365"};
  var SOLUTIONS = { Essentials: ["net-mon", "net-dev", "ipam", "srv", "facilities", "m365", "itam", "itsm"], Professional: ["net-mon", "net-dev", "ipam", "ncm", "nac", "srv", "db", "facilities", "m365", "itam", "licence", "itsm", "siem-core", "incidents", "ti", "identity", "pt-vapt", "grc-core", "fw-ecc", "fw-pdpl", "risk", "policy", "ai-assist"], Enterprise: null,
    "Cyber Security": ["siem-core", "siem-detect", "ueba", "incidents", "dfir", "ti", "tiwatch", "insider", "email", "endpoint", "identity", "pam", "awareness", "pt-vapt", "pt-infra", "pt-app", "pt-live", "pt-assure", "hardening", "asm", "pki", "ai-assist", "ai-soar", "ai-guard"], "Network": ["net-mon", "nac", "net-dev", "ipam", "ncm", "cisco-upd", "uc", "pki", "itam", "ai-assist"], "Servers & Infrastructure": ["srv", "infra-auto", "backup", "db", "mail", "apps", "patch", "desktops", "itam", "licence", "m365", "facilities", "print", "pam", "ai-assist"], "GRC, Audit & Privacy": ["grc-core", "grc-ai", "fw-ecc", "fw-sama", "fw-ia", "fw-iso", "fw-pdpl", "fw-ndmo", "risk", "itaudit", "audit-assure", "policy", "regchange", "aigov", "bcm", "dataprot"] };
  // modules added after the first catalogue (Nov 2026): their pages used to belong to no module (Business Risk) or to a broad one
  // (EAM under IT assets, Workflow Automation under Command Center). "added" keeps them ON for an organisation whose saved choice
  // is older than the module - a new module never hides pages someone was using; an administrator switches it off on purpose.
  CAT.push(["brisk", "Risk & Governance", "Business risk & capital", "Enterprise risk management, risk appetite, RCSA (Start a Risk Assessment), solvency & capital (IA SCA), the business-risk register and reports", [], { sku: "grc", requires: ["risk"], added: "2026-11-21" }]);
  CAT.push(["eam", "Assets & Licences", "Enterprise asset management", "Work orders, maintenance plans, spare stock, purchase requests, deploy and retire, with machine learning and an AI advisor", [], { sku: "itam", requires: ["itam"], added: "2026-11-21" }]);
  CAT.push(["workflow", "Command Center", "Workflow automation", "Business requests to the IT teams with ML routing, SLA breach risk, bottlenecks and demand forecasts; scheduled evidence requests", [], { sku: "itsm", added: "2026-11-21" }]);
  AREA.brisk = "brisk"; PAGE.eam = "eam"; PAGE["workflow-automation"] = "workflow";
  // Microsoft 365 Backup (Dec 2026): mailboxes, OneDrive and SharePoint through Graph + VB365 monitoring - its own module so an organisation
  // that does not have it (brand: not in modules_on, the default) never sees it; part of Backup & recovery's solutions
  CAT.push(["m365-backup", "Servers & Cloud", "Microsoft 365 backup", "Mailboxes, OneDrive and SharePoint backed up through Microsoft Graph (incremental, deduplicated, encrypted, NAS / S3 / Azure with immutability) and Veeam Backup for Microsoft 365 monitored, restores four-eyes", [], { sku: "ops", requires: ["backup"], added: "2026-12-07" }]);
  PAGE["m365-backup"] = "m365-backup";
  // AI Security Swarm (Dec 2026): specialist AI agents investigating together - its own module, made for one organisation (brand: off
  // unless modules_on lists ai-swarm), part of the AI analysts' solutions
  CAT.push(["ai-swarm", "AI & Automation", "AI Security Swarm", "Specialist AI security agents (identity, endpoint, network, email, cloud, data, exposure, threat intel) that investigate together and hand a person one case draft; actions are proposals a different person approves", [], { sku: "ai", requires: ["ai-guard", "siem-core"], added: "2026-12-08" }]);
  PAGE["ai-security-swarm"] = "ai-swarm";
  // Dynamics 365 (the hub and its depth pages) is one subject: the Applications & performance module, wherever the menu puts it
  ["dynamics-365", "dynamics-performance", "dynamics-diagnosis"].forEach(function (k) { PAGE[k] = "apps"; });
  ["Professional", "Enterprise"].forEach(function (k) { if (Array.isArray(SOLUTIONS[k])) ["eam", "workflow"].forEach(function (id) { if (SOLUTIONS[k].indexOf(id) < 0) SOLUTIONS[k].push(id); }); });
  ["Enterprise", "GRC, Audit & Privacy"].forEach(function (k) { if (Array.isArray(SOLUTIONS[k]) && SOLUTIONS[k].indexOf("brisk") < 0) SOLUTIONS[k].push("brisk"); });
  if (Array.isArray(SOLUTIONS["Servers & Infrastructure"]) && SOLUTIONS["Servers & Infrastructure"].indexOf("workflow") < 0) SOLUTIONS["Servers & Infrastructure"].push("workflow");
  function withNew(mods, savedAt) { if (!Array.isArray(mods)) return mods; var t = Date.parse(savedAt || ''), out = mods.slice();
    CAT.forEach(function (m) { if (m[5].added && out.indexOf(m[0]) < 0 && (!isFinite(t) || t < Date.parse(m[5].added))) out.push(m[0]); }); return out; }
  var BY = {}; CAT.forEach(function (m) { BY[m[0]] = m; });
  function file(h) { return String(h || '').split('#')[0].split('?')[0].split('/').pop(); }
  // a platform page's module: the page's own entry, else its area's
  // the registry may load after this file on portal pages: everything below waits for it (init), and works on the FULL copy
  var OF = {}, AOF = {}, FULL = null;
  // a job role whose "All platform dashboards" is off sees only the dashboard sections of its functions (Roles & Functions);
  // the person's own pages (My Work, My Workspace) always stay
  var FN_AREAS = { command: ['cmd'], soc: ['soc'], incidents: ['soc'], identity: ['usr', 'eps'], vuln: ['pt'], compliance: ['cmp'], audit: ['aud'], privacy: ['pdpl'], risk: ['grc'], brisk: ['brisk'],
    network: ['net'], servers: ['srv', 'db', 'stor', 'app'], assets: ['ast'], facilities: ['eud'], m365: ['usr'], admin: ['adm'], ai: ['ai'] };
  // functions narrower than a section: they open these pages only (Roles & Functions: Virtualization / Windows / Exchange /
  // Backup only, for one engineer each); the same lists are the engineer's home on index.html
  var FN_PAGES = {
    virtualization: ['virtualization', 'vmware-servers', 'vsphere-studio', 'nutanix-vms', 'virtual-network-map', 'capacity', 'virt-power', 'ai-virt-admin', 'server-availability', 'remote-console', 'dr-replication'],
    windows: ['windows-servers', 'windows-admin', 'ad-exchange', 'server-availability', 'capacity', 'remote-console'],
    exchange: ['exchange-servers', 'exchange-admin', 'exchange-hybrid', 'ad-exchange', 'email-route-map', 'email-dashboard', 'email-security', 'libraesva', 'server-availability', 'remote-console'],
    backup: ['backup', 'm365-backup', 'storage', 'dr-studio', 'dr-replication', 'dr-drills', 'server-availability'],
    databases: ['databases', 'db-morning', 'db-dashboard', 'db-health-statement', 'db-connections', 'db-sessions', 'oracle-tuning', 'db-servers', 'db-audit', 'oracle-licences', 'oracle-licence-report', 'db-replication', 'ai-dba', 'ai-sql-dba', 'oracle-linux-servers', 'solaris-servers', 'server-availability', 'remote-console'] };
  var OWN = { 'my-work.html': 1, 'my-workspace.html': 1, 'index.html': 1, 'workflow-automation.html': 1 };   // every role: requests to and from the IT teams
  function init() {
    if (FULL || !window.ZYB_NAV || !window.ZYB_NAV.length) return !!FULL;
    FULL = window.ZYB_NAV.map(function (a) { return Object.assign({}, a, { pages: a.pages.slice() }); });
    FULL.forEach(function (a) { a.pages.forEach(function (p) { var k = file(p.h).replace(/\.html$/, ''); OF[p.h] = PAGE[k] || AREA[a.id] || null; AOF[p.h] = a.id; }); });
    // an entry that opens a view of a page (server-hardware.html?view=blades) also answers for the page itself, unless the page
    // has its own entry: every lookup below goes by file name, and a page found nowhere would be open to every role and module
    FULL.forEach(function (a) { a.pages.forEach(function (p) { var f = file(p.h); if (f !== p.h && !(f in AOF)) { OF[f] = OF[p.h]; AOF[f] = a.id; } }); });
    sectorPrune();
    return true;
  }
  // the organisation's sector (brand setting): the catalogue and the ready-made solutions offer only what applies - a module in
  // modules_off, or one whose every page is in pages_off (and that has no portal view), is not offered on Modules & Solutions;
  // its pages stay off. Pages in pages_off are not counted. Product builds (frameworks_all) keep the whole catalogue.
  function sectorPrune() {
    var O = window.ZYB_ORG || {}; if (O.frameworks_all || (!(O.modules_off || []).length && !(O.pages_off || []).length)) return;
    var offP = {}; (O.pages_off || []).forEach(function (k) { offP[k + '.html'] = 1; });
    Object.keys(OF).forEach(function (h) { if (offP[file(h)]) delete OF[h]; });
    FULL.forEach(function (a) { a.pages = a.pages.filter(function (p) { return !offP[file(p.h)]; }); });
    var gone = {}; (O.modules_off || []).forEach(function (id) { gone[id] = 1; });
    CAT.forEach(function (m) { var o = m[5] || {}; if (o.core) { delete gone[m[0]]; return; } var had = false, left = false;
      Object.keys(AOF).forEach(function (h) { var k = file(h).replace(/\.html$/, ''), mod = PAGE[k] || AREA[AOF[h]] || null; if (mod === m[0]) { had = true; if (!offP[file(h)]) left = true; } });
      if (had && !left && !(m[4] || []).length) gone[m[0]] = 1; });
    for (var i = CAT.length - 1; i >= 0; i--) if (gone[CAT[i][0]]) { delete BY[CAT[i][0]]; CAT.splice(i, 1); }
    Object.keys(SOLUTIONS).forEach(function (k) { if (Array.isArray(SOLUTIONS[k])) { SOLUTIONS[k] = SOLUTIONS[k].filter(function (id) { return !gone[id]; }); if (!SOLUTIONS[k].length) delete SOLUTIONS[k]; } });
  }
  function moduleOf(h) { init(); var f = file(h); return OF[f] || PAGE[f.replace(/\.html$/, '')] || null; }
  function pagesOf(id) { init(); var out = []; (FULL || []).forEach(function (a) { a.pages.forEach(function (p) { if (OF[p.h] === id) out.push(p); }); }); return out; }
  // the modules on: a saved list (prerequisites included when it was saved) + the mandatory ones; no list = everything
  function enabledSet(mods) {
    var on = {};
    if (!mods) { CAT.forEach(function (m) { on[m[0]] = 1; }); return on; }
    CAT.forEach(function (m) { if (m[5].core) on[m[0]] = 1; }); mods.forEach(function (id) { if (BY[id]) on[id] = 1; });
    var changed = true; while (changed) { changed = false; Object.keys(on).forEach(function (id) { ((BY[id] && BY[id][5].requires) || []).forEach(function (q) { if (!on[q]) { on[q] = 1; changed = true; } }); }); }
    return on;
  }
  function withRequires(ids) { var on = {}; (ids || []).forEach(function (id) { if (BY[id]) on[id] = 1; }); var changed = true; while (changed) { changed = false; Object.keys(on).forEach(function (id) { ((BY[id] && BY[id][5].requires) || []).forEach(function (q) { if (!on[q]) { on[q] = 1; changed = true; } }); }); } return Object.keys(on); }

  // ---- the subscription in force: the last answer is kept so the menu is right on the first paint of the next page
  var KEY = 'zyb-subscription', ST = null;
  try { ST = JSON.parse(localStorage.getItem(KEY) || 'null'); } catch (e) { ST = null; /* no storage: everything shows until the answer */ }
  function offSub(h) { if (!ST || !ST.modules || ST.admin) return false; var m = moduleOf(h); if (!m) return false; return !enabledSet(withNew(ST.modules, ST.updated))[m]; }
  function offRole(h) { if (!ST || !ST.areas || ST.admin) return false; init(); var f = file(h); if (OWN[f]) return false; var a = AOF[f]; if (ST.pages && ST.pages.indexOf(f.replace(/\.html$/, '')) >= 0) return false; return !!a && ST.areas.indexOf(a) < 0; }
  // ---- the organisation's sector (brand setting, vendor/zyb-org.js): modules and pages that do not apply to it are off for
  // everyone, administrators included, on every menu, search and the home page. A module comes back when an administrator
  // adds it on purpose in Modules & Solutions (the saved choice names it); a page listed in pages_off stays off.
  var ORG = window.ZYB_ORG || {}, SEC_MOD = {}, SEC_PAGE = {};
  (ORG.modules_off || []).forEach(function (id) { SEC_MOD[id] = 1; }); (ORG.pages_off || []).forEach(function (k) { SEC_PAGE[k] = 1; });
  function offSector(h) {
    var f = file(h), k = f.replace(/\.html$/, ''); if (SEC_PAGE[k]) return true;
    var m = moduleOf(h); if (!m || !SEC_MOD[m]) return false;
    return !(ST && Array.isArray(ST.modules) && ST.modules.indexOf(m) >= 0);
  }
  function off(h) { return offSector(h) || offSub(h) || offRole(h); }
  function areasOf(me) {   // null = every section
    var r = me && me.role; if (!r || !r.functions || (r.functions.dashboards || 'none') !== 'none') return null;
    var out = []; Object.keys(FN_AREAS).forEach(function (k) { if ((r.functions[k] || 'none') !== 'none') FN_AREAS[k].forEach(function (a) { if (out.indexOf(a) < 0) out.push(a); }); });
    return out;
  }
  function pagesOfRole(me) {   // the single pages a role opens outside its sections ([] = none)
    var r = me && me.role, out = []; if (!r || !r.functions) return out;
    Object.keys(FN_PAGES).forEach(function (k) { if ((r.functions[k] || 'none') !== 'none') FN_PAGES[k].forEach(function (p) { if (out.indexOf(p) < 0) out.push(p); }); });
    return out;
  }
  // the registry itself is narrowed, so the sidebar, search and home page built from it never offer a page outside the subscription
  function narrow() {
    if (!init()) return;
    window.ZYB_NAV.length = 0;
    FULL.forEach(function (a) { var ps = a.pages.filter(function (p) { return !off(p.h); }); if (ps.length) window.ZYB_NAV.push(Object.assign({}, a, { pages: ps })); });
  }
  narrow();
  (function wait(n) { if (init()) { apply(); return; } if (n < 100) setTimeout(function () { wait(n + 1); }, 100); })(0);   // portal: the registry arrives later
  // menus already drawn (the portal sidebar's platform links, the dashboard sidebar): hide links to pages outside it
  function hideLinks() {
    var sel = 'ul.nav a[href], ul.nav [data-zyb-href], #zyb-side a[href], [data-zyb-menu] a[href], [data-zyb-menu][data-zyb-href]';
    Array.prototype.forEach.call(document.querySelectorAll(sel), function (el) {
      var h = el.getAttribute('data-zyb-href') || el.getAttribute('href') || ''; if (!/\.html(\?|#|$)/.test(h)) return;
      var item = el.closest('li') || el, isOff = off(h);
      if (isOff && !item.hasAttribute('data-zyb-sub-off')) { item.setAttribute('data-zyb-sub-off', '1'); item.style.display = 'none'; }
      else if (!isOff && item.hasAttribute('data-zyb-sub-off')) { item.removeAttribute('data-zyb-sub-off'); item.style.display = ''; }
    });
    // links and tiles inside a page (home page tiles, "open ..." links) to a page the organisation's sector switches off
    // a page switched off whose job another page does (brand pages_alt, vendor/zyb-org.js zybPageFor): the link opens that page
    // instead of being hidden - also the tiles and rows a page draws with data-go
    if (ORG.pages_off && typeof window.zybPageFor === 'function') Array.prototype.forEach.call(document.querySelectorAll('main a[href], main [data-go]'), function (el) {
      var at = el.hasAttribute('data-go') ? 'data-go' : 'href', h = el.getAttribute(at) || ''; if (!/\.html(\?|#|$)/.test(h) || !offSector(h)) return;
      var to = window.zybPageFor(h); if (to !== h) { el.setAttribute(at, to); el.setAttribute('data-zyb-alt-from', h); }
    });
    if (ORG.modules_off || ORG.pages_off) Array.prototype.forEach.call(document.querySelectorAll('main a[href]'), function (el) {
      var h = el.getAttribute('href') || ''; if (!/\.html(\?|#|$)/.test(h)) return;
      var isOff = offSector(h);
      if (isOff && !el.hasAttribute('data-zyb-sector-off')) { el.setAttribute('data-zyb-sector-off', '1'); el.style.display = 'none'; }
      else if (!isOff && el.hasAttribute('data-zyb-sector-off')) { el.removeAttribute('data-zyb-sector-off'); el.style.display = ''; }
    });
    // a section with no page left: its heading row goes too (portal menu and dashboard sidebar)
    if (!init()) return;
    FULL.forEach(function (a) { var all = a.pages.every(function (p) { return off(p.h); });
      Array.prototype.forEach.call(document.querySelectorAll('li.zyb-area[data-zyb-area="' + a.id + '"], #zyb-side .zs-area[data-a="' + a.id + '"], li.zyb-sg[data-zyb-area="' + a.id + '"]'), function (el) {
        if (all && !el.hasAttribute('data-zyb-sub-off')) { el.setAttribute('data-zyb-sub-off', '1'); el.style.display = 'none'; }
        else if (!all && el.hasAttribute('data-zyb-sub-off')) { el.removeAttribute('data-zyb-sub-off'); el.style.display = ''; } }); });
  }
  // a platform page opened directly while outside the subscription: say why instead of showing it
  function guardPage() {
    if (!/\/dashboards\//.test(location.pathname) || !off(location.pathname)) return;
    // switched off for the organisation but another page does its job (brand pages_alt): a bookmark opens that page
    if (offSector(location.pathname) && typeof window.zybPageFor === 'function') { var here = file(location.pathname), alt = window.zybPageFor(here + location.search + location.hash);
      if (alt !== here + location.search + location.hash) { try { location.replace(alt); return; } catch (e) { /* no navigation here: the notice below says why */ } } }
    var m = BY[moduleOf(location.pathname)], bySector = offSector(location.pathname), byRole = !bySector && !offSub(location.pathname), main = document.querySelector('main') || document.body; if (!main || main.getAttribute('data-zyb-sub-blocked')) return;
    main.setAttribute('data-zyb-sub-blocked', '1');
    var box = document.createElement('div'); box.setAttribute('role', 'alert'); box.style.cssText = 'max-width:640px;margin:48px auto;padding:20px 24px;border:1px solid var(--tblr-border-color,#334);border-radius:12px;font:14px/1.5 system-ui,sans-serif';
    var h = document.createElement('h2'); h.textContent = bySector ? 'Not used in this organisation' : byRole ? 'Not part of your job role' : 'Not in your organisation\'s subscription'; h.style.cssText = 'margin:0 0 8px;font-size:18px';
    var p = document.createElement('p'); p.textContent = bySector ? 'This page' + (m ? ' belongs to "' + m[2] + '", which' : '') + ' does not apply to this organisation (its sector, regulators or equipment). It is switched off in the brand setting; an administrator can add a module back in Platform Admin \u2192 Modules & Solutions.' : byRole ? 'Your job role' + (ST.roleName ? ' "' + ST.roleName + '"' : '') + ' does not include this section. An administrator can change it in Platform Admin \u2192 Roles & Functions.'
      : 'This page belongs to "' + (m ? m[2] : 'a module') + '", which your organisation has not switched on. An administrator can add it in Platform Admin \u2192 Modules & Solutions.';
    box.appendChild(h); box.appendChild(p);
    Array.prototype.forEach.call(main.children, function (c) { c.style.display = 'none'; }); main.appendChild(box);
  }
  function apply() { narrow(); hideLinks(); guardPage(); try { window.dispatchEvent(new CustomEvent('zyb-subscription', { detail: ST })); } catch (e) { /* old browser: menus refresh on the next page */ } }
  // ONE read of the job role per page (/api/itam/roles/me): zyb-dash.js and zyb-modules.js both need it and each asked for it;
  // whichever runs first starts the request, the other gets the same answer. Kept for this page only (no stored permission).
  window.zybRolesMe = window.zybRolesMe || (function () {
    var P = null;
    return function () {
      if (!P) P = new Promise(function (ok) {
        var x = new XMLHttpRequest(); x.open('GET', '/api/itam/roles/me'); x.withCredentials = true; x.timeout = 15000; x.zybQuiet = true;
        x.onload = function () { var j = null; try { j = JSON.parse(x.responseText); } catch (e) { j = null; /* not JSON: treated as no role */ } ok({ status: x.status, json: x.status === 200 ? j : null }); };
        x.onerror = x.ontimeout = function () { ok({ status: 0, json: null }); /* no answer: as before, administrators approve */ };
        x.send();
      });
      return P;
    };
  })();
  var busy = false;
  function load() {
    if (busy || typeof fetch !== 'function') return; busy = true;
    var q = function (u) { return fetch(u, { credentials: 'same-origin', cache: 'no-store', zybQuiet: true }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }); };
    Promise.all([q('/auth/org'), q('/auth/whoami'), window.zybRolesMe().then(function (r) { return r.json; })]).then(function (R) {
      busy = false;
      if (!R[0] && !R[2]) return;   // no answer: keep what was known (a missing service must not hide the whole platform)
      var org = R[0] || (ST || {});
      ST = { modules: Array.isArray(org.modules) ? org.modules : null, edition: org.edition || null, updated: org.updated || null, admin: !!(R[1] && String(R[1].role || '').toLowerCase() === 'admin'),
        areas: areasOf(R[2]), pages: pagesOfRole(R[2]), roleName: R[2] && R[2].role ? R[2].role.name : null };
      try { localStorage.setItem(KEY, JSON.stringify(ST)); } catch (e) { /* no storage: the next page asks again */ }
      apply();
    });
  }
  window.ZybModules = { CAT: CAT, SKU: SKU, SOLUTIONS: SOLUTIONS, AREA: AREA, PAGE: PAGE, byId: function (id) { return BY[id] || null; }, moduleOf: moduleOf, pagesOf: pagesOf,
    enabledSet: enabledSet, withNew: withNew, withRequires: withRequires, off: off, offSector: offSector, areasOf: areasOf, pagesOfRole: pagesOfRole, FN_AREAS: FN_AREAS, FN_PAGES: FN_PAGES, state: function () { return ST; }, set: function (st) { ST = st; try { localStorage.setItem(KEY, JSON.stringify(ST)); } catch (e) { /* no storage */ } apply(); }, reload: load, full: function () { init(); return FULL; } };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { hideLinks(); guardPage(); load(); }); else { hideLinks(); guardPage(); load(); }
  try { new MutationObserver(function () { clearTimeout(window.__zybSubT); window.__zybSubT = setTimeout(hideLinks, 120); }).observe(document.documentElement, { childList: true, subtree: true }); } catch (e) { /* no observer: links are checked on load */ }
})();
