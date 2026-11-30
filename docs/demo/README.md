# Demo feature map

What to show in a TechDetechtives demo, and which framework each feature lines up with. Version 1.0.0. "Aligned to" names the framework area a feature supports; it is not a certification.

## At a glance

One monitoring stack for IT and OT networks: network IDS, endpoint detection, OT protocol monitoring, asset inventory, vulnerability scanning, deception and ticketing, on your own hosts. Built on Security Onion (Suricata, Zeek, Strelka, Elastic): its code and images are unchanged, and TechDetechtives configures and extends it through its customization points (see [MODIFICATIONS.md](../../MODIFICATIONS.md)), adding its own rules, services and pages.

| Component | What the audience sees | Runs on |
| --- | --- | --- |
| Platform (Security Onion + overlay) | Alerts page, hunting, TechDetechtives login banner and overview page, TechDetechtives rule sets | Security Onion manager |
| Network and OT inventory | Device list, traffic map, industrial operations, changes since baseline, published advisories | Analytics machine, port 8445 |
| Vulnerability scanning | Greenbone scans, findings dashboard and reports | Analytics machine, port 8444 |
| Ticketing | Every medium or higher alert as a DFIR-IRIS ticket | Analytics machine, port 8443 |
| Honeypot | Decoy services; any contact becomes an alert and a ticket | Its own small VM |
| Rule factory | Newly exploited CVEs (CISA KEV) drafted into tested rules for analyst approval; exposure check against scan findings | GitHub (drafting); analytics machine (exposure check) |
| Analytics workbench | Jupyter and Spark notebooks over platform data (HELK-derived) | Analytics machine |
| Analyst skills | Guidance for an AI assistant: detections, hunting, triage | Analyst's machine |

## Features and what each is aligned to

| Area | Feature | Aligned to |
| --- | --- | --- |
| Network IDS | Suricata with Emerging Threats Open plus 63 TechDetechtives rules (OT, floods, web attacks, general) | IDS/NSM; MITRE ATT&CK Enterprise and ICS; NIST CSF DE.CM; IEC 62443 SR 6.2 |
| Network security monitoring | Zeek connection and protocol records for every session, searchable on the platform | NSM; NIST CSF DE.CM, DE.AE; IEC 62443 SR 2.8, SR 6.1 |
| OT protocol detection | 40 Suricata OT rules: Modbus, DNP3, EtherNet/IP-CIP, Siemens S7, IEC 104, Honeywell Experion, OT boundary crossing | MITRE ATT&CK for ICS; IEC 62443 SR 5.1, SR 6.2 |
| OT operations via Zeek | 3 Sigma rules: BACnet device restart or silenced, BACnet objects changed, S7 program download or upload | ATT&CK for ICS T0816, T0814, T0843, T0845, T0836 |
| Honeywell Experion (C300/C200/ACE) | 6 rules following CISA ICSA-21-278-04, -23-194-06, -25-205-03 | ATT&CK for ICS T0866, T0839, T0883; vendor advisories |
| Flood and DoS detection | 17 rate rules: ICMP, SYN, UDP floods, amplification, fragment floods, IPv6 RA floods, floods at controller ports | ATT&CK T1498, T1499; ICS T0814 |
| Layer 2 attack detection | Zeek script + 5 Sigma rules: ARP poisoning, address takeover, MAC flooding, software-set MACs, ARP sweeps | ATT&CK T1557.002, T1040, T1498, T1018; ICS T0830 |
| Endpoint detection | 18 Sigma rules on Elastic Agent logs: credential theft, web shells, encoded PowerShell, LOLBins, persistence, defence evasion, ransomware precursors | MITRE ATT&CK Enterprise (below) |
| File scanning | 13 YARA rules in Strelka: web shells, Mimikatz, loaders, PowerShell cradles; TRITON and SCADA attack modules | ATT&CK T1505.003, T1003; ICS T0821, T0880 |
| Asset inventory | Devices, roles, vendor/model/firmware from EtherNet/IP and BACnet, card maker, names from DHCP and NTLM; passive only | NIST CSF ID.AM; IEC 62443 SR 7.8; NIST SP 800-82 |
| Traffic map and baseline | Who talks to whom per protocol and zone; after learning, new devices, control commands and conversations become alerts | ATT&CK for ICS T0886, T0855, T0846; NIST CSF DE.AE; IEC 62443 zones and conduits |
| Published advisories | JPCERT/CC, JVN, JVN iPedia, CISA ICS (CSAF), CISA KEV, matched against devices, scan findings and the site's product list | NIST CSF ID.RA; IEC 62443-2-3 patch management |
| Vulnerability scanning | Greenbone/OpenVAS, findings dashboard, reports, findings into the platform and tickets | NIST CSF ID.RA; IEC 62443 SR 7.6 |
| Rule factory | CISA KEV remote-code-execution flaws drafted into Suricata, Sigma and YARA rules with tests, as pull requests | Detection engineering; ATT&CK T1190 |
| Deception | OpenCanary honeypot; each contact becomes an alert and a ticket | MITRE Engage; ATT&CK discovery and lateral movement |
| Case management | DFIR-IRIS: one ticket per medium or higher alert | NIST CSF RS.MA, RS.AN; NIST SP 800-61 |
| Threat hunting | Jupyter + Spark notebooks, td_hunt library | NIST CSF DE.AE |
| Detection validation | Each Sigma rule paired with an Atomic Red Team test in `platform/detections/validation.yml` | MITRE ATT&CK via Atomic Red Team |
| AI analyst assistance | 4 platform skills + 26 community skills | Analyst workflow |

## MITRE ATT&CK Enterprise coverage

Tags as written in the rule files (ATT&CK v19 numbering: T1685 is the newer home of "Disable or Modify Tools"). The community rule sets on the platform add much wider coverage.

| Tactic | Technique | TechDetechtives rule |
| --- | --- | --- |
| Initial Access | T1190 Exploit Public-Facing Application | Web server or PHP starts a shell (Linux, Windows); PHP-CGI injection CVE-2024-4577 (Suricata) |
| Initial Access | T1566.001 Spearphishing Attachment | Office application starting a script interpreter |
| Execution | T1059.001 PowerShell | Encoded command with hidden window; Base64 decode and invoke |
| Execution | T1059.003 / T1059.004 Windows and Unix shell | Web server starts a shell; Linux reverse shell; download piped into a shell |
| Execution | T1047 WMI | WMI provider host spawning a script interpreter |
| Execution | T1204.002 Malicious File | Office application starting a script interpreter |
| Persistence | T1505.003 Web Shell | Web server starts a shell; web shell requests (Suricata); web shell files (YARA) |
| Persistence | T1053.005 Scheduled Task | Scheduled task running a script or user-writable file |
| Persistence / Privilege Escalation | T1543.003 Windows Service | Service created to run a script or user-writable file |
| Defense Evasion | T1685 / T1562.001 Disable or Modify Tools | Microsoft Defender switched off or excluded |
| Defense Evasion | T1685.005 / T1070.001 Clear Windows Event Logs | Event logs cleared from the command line |
| Defense Evasion | T1027, T1140 Obfuscation, Decode | Encoded PowerShell; certutil decode |
| Defense Evasion | T1218.005 / T1218.010 mshta, regsvr32 | mshta or regsvr32 running a remote script |
| Credential Access | T1003.001 LSASS Memory | LSASS dump through comsvcs.dll |
| Credential Access | T1003.002 SAM | Credential registry hives saved to a file |
| Credential Access | T1003.003 NTDS | Active Directory database extraction |
| Credential Access / Collection | T1557.002 ARP Cache Poisoning | Layer 2: two cards claim one address; address taken over; unasked ARP answers |
| Discovery | T1018, T1040 | ARP sweeps, new cards; MAC flooding |
| Command and Control | T1105 Ingress Tool Transfer | certutil download; download piped into a shell |
| Impact | T1490 Inhibit System Recovery | Backups or recovery options destroyed |
| Impact | T1498 Network Denial of Service | MAC flooding; 17 flood rules |

## MITRE ATT&CK for ICS coverage

Tagged in the Sigma rule files today:

| Technique | Rule |
| --- | --- |
| T0816 Device Restart/Shutdown | BACnet device told to restart or stop communicating |
| T0814 Denial of Service | BACnet device told to restart or stop communicating |
| T0843 Program Download | Siemens S7 program downloaded to a PLC; BACnet objects or files written |
| T0845 Program Upload | Siemens S7 program uploaded from a PLC |
| T0836 Modify Parameter | BACnet objects created, deleted or files written |

Mapped for the demo (the Suricata OT rules carry no ATT&CK tags):

| Technique | What detects it |
| --- | --- |
| T0816 Device Restart/Shutdown | DNP3 cold/warm restart; CIP Identity reset; S7 PLC stop/start; IEC 104 reset process; Modbus restart communications |
| T0858 Change Operating Mode | S7 PLC stop; DNP3 stop/start application; CIP stop service |
| T0809 Data Destruction | S7 program block deleted; DNP3 file deleted; DNP3 initialize data |
| T0839 Module Firmware | Modbus firmware replacement (function 125); program code sent to an Experion controller |
| T0843 Program Download | Modbus UMAS (90), Modicon (126), Concept (40) programming functions; DNP3 configuration activated |
| T0814 Denial of Service | Modbus force listen-only; flood at controller ports (1900314); DNP3 unsolicited disabled |
| T0878 Alarm Suppression | DNP3 unsolicited reporting disabled |
| T0855 Unauthorized Command Message | Modbus write from outside; broadcast write; inventory "station that never sent control commands now does" |
| T0888 Remote System Information Discovery | Modbus Read Device ID / Report Server ID; EtherNet/IP List Identity from outside |
| T0883 Internet Accessible Device / T0886 Remote Services | OT boundary rules; Experion engineering port reached from outside |
| T0866 Exploitation of Remote Services | Experion folder traversal (CVE-2021-38399 pattern) |
| T0830 Adversary-in-the-Middle | Layer 2 watch: ARP poisoning, address takeover |
| T0821 Modify Controller Tasking / T0880 Loss of Safety | YARA: TRITON framework files; scripts that stop or reprogram a controller |
| T0846 Remote System Discovery | Network inventory: new device; ARP sweeps |

## OT protocol coverage

Ten industrial protocols are decoded by Suricata or Zeek; about fifteen more are recognised by port and watched at the network boundary. Full detail: [DETECTION-COVERAGE.md](../DETECTION-COVERAGE.md).

| Protocol | Vendors | Suricata | Zeek | TechDetechtives rules |
| --- | --- | --- | --- | --- |
| Modbus/TCP incl. UMAS | Schneider Electric and most others | Decoded | Decoded | Listen-only, restart, firmware, programming, broadcast and outside writes, ID queries |
| DNP3 | Utilities; GE, ABB, SEL, Schneider | Decoded | Decoded | Restarts, stop/start, unsolicited disabled, file and configuration operations |
| EtherNet/IP, CIP | Rockwell / Allen-Bradley, Omron | Decoded | Decoded | Identity reset, stop, network settings changed, List Identity from outside |
| S7comm, S7comm-plus | Siemens | Fixed bytes | Decoded | PLC stop, start, block delete; program download and upload |
| IEC 60870-5-104 | ABB, Siemens, Schneider | Fixed bytes | No | Reset process command |
| BACnet/IP | Honeywell, Johnson Controls, Siemens | No | Decoded | Device restarted or silenced; objects and files changed |
| PROFINET, OPC UA, EtherCAT, BSAP | Siemens, cross-vendor, Beckhoff, Emerson | No | Decoded | Recorded; no rules yet |
| IEC 61850 MMS, ICCP | Substations | No | Connection only | Boundary rule |
| Honeywell Experion (TCP 55553, 55555) | Honeywell C200, C300, ACE | Port | Port | Six advisory-based rules |
| GE SRTP, Omron FINS, MELSEC, CODESYS, ADS, Fox, HART-IP, KNX, TriStation and more | As named | Port | Port | Boundary rules |

## Framework alignment

| Framework | Area | How TechDetechtives supports it |
| --- | --- | --- |
| NIST CSF 2.0 | ID.AM Asset Management | Passive device inventory with vendor, model, firmware and roles |
| NIST CSF 2.0 | ID.RA Risk Assessment | Greenbone scans; published advisories matched to devices and findings; CISA KEV flagging |
| NIST CSF 2.0 | DE.CM Continuous Monitoring | Suricata, Zeek, Strelka, Elastic Agent; OT and layer 2 rules |
| NIST CSF 2.0 | DE.AE Adverse Event Analysis | Alerts page, hunting, notebooks, baseline changes |
| NIST CSF 2.0 | RS.MA / RS.AN Incident Management and Analysis | DFIR-IRIS tickets for every medium or higher alert |
| IEC 62443-3-3 | SR 2.8 Auditable events, SR 6.1 Audit log accessibility | Every connection and alert stored and searchable |
| IEC 62443-3-3 | SR 6.2 Continuous monitoring | Network IDS and OT rules on mirrored traffic |
| IEC 62443-3-3 | SR 5.1 Network segmentation (verification) | Boundary rules; traffic map by zone; new conversations across zones |
| IEC 62443-3-3 | SR 7.8 Control system component inventory | Network inventory |
| IEC 62443-2-3 | Patch management | Advisories from CISA ICS and JVN matched against announced models and versions |
| NIST SP 800-82 Rev. 3 | OT monitoring guidance | Passive monitoring; the inventory sends no packets to the control network |
| MITRE Engage | Deception | Honeypot decoys |

## Suggested demo flow (about 42 minutes, mixed management audience)

Lead with the business risk, show four live moments that end in a ticket, and keep the technical depth for questions.

1. **The risk and the answer** (5 min): attacks now cross from the office into the plant; one stack watches both, on site, built on open source. Show the design picture.
2. **"Do we know what we have?"** (7 min, live): the inventory on port 8445. Every device, its role and firmware, found without sending a single packet to the plant. The traffic map by zone.
3. **An attack on the plant** (8 min, live): from the attacker VM, a Siemens PLC STOP. Within a minute: the alert, the inventory's "new station sending control commands", and the DFIR-IRIS ticket. Narrate the timeline, not the packet.
4. **An attack on the office** (6 min, live): a ransomware precursor on the Windows victim (backups deleted, or a credential dump). The alert carries its MITRE ATT&CK technique and opens a ticket.
5. **"Are we exposed?"** (6 min, live): the Advisories page, with a CISA advisory matched to one of our controllers and flagged if attackers already use it; then the vulnerability dashboard.
6. **Coverage on one page** (5 min): the ATT&CK and ATT&CK for ICS tables and the framework alignment (NIST CSF 2.0, IEC 62443).
7. **Limits and next step** (5 min): the known limitations below, then a proposed pilot on one site.

Held back for technical questions: layer 2 attacks (ARP poisoning), floods at controller ports, the honeypot, and hunting notebooks.

Rehearse the live moments in the lab ([lab/README.md](../../lab/README.md)) beforehand, and keep a screen recording of each as a fallback.

## Known limitations

- **Detects, does not block.** The sensor sees a mirrored copy of traffic; it alerts and records, it cannot stop or shape traffic.
- **OT is passive.** The inventory never sends a packet to the control network. Proprietary protocols (Honeywell CDA, ABB, Emerson, Yokogawa) are seen as connections, not decoded.
- **Experion CDA flaws (Crit.IX)** have no signature: the protocol and attack messages are unpublished. Coverage is by reachability, floods and the baseline.
- **No CF9-specific rule** is claimed; none of the published advisories names the CF9.
- **Framework rows are alignment, not certification.**
- **Built on open source:** Security Onion, Suricata, Zeek, Greenbone, DFIR-IRIS, OpenCanary; see [NOTICE.md](../../NOTICE.md).
