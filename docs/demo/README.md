# Demo feature map

What to show in a TechDetechtives demo, and which framework each feature lines up with. Version 1.1.0. "Aligned to" names the framework area a feature supports; it is not a certification.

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
| Network IDS | Suricata with Emerging Threats Open plus 83 TechDetechtives rules (OT, floods, web attacks, general), each tagged with its ATT&CK technique | IDS/NSM; MITRE ATT&CK Enterprise and ICS; NIST CSF DE.CM; IEC 62443 SR 6.2 |
| Network security monitoring | Zeek connection and protocol records for every session, searchable on the platform | NSM; NIST CSF DE.CM, DE.AE; IEC 62443 SR 2.8, SR 6.1 |
| OT protocol detection | 60 Suricata OT rules: Modbus, DNP3, EtherNet/IP-CIP, Siemens S7, IEC 104, Honeywell Experion, OT boundary crossing, rogue masters, reads from outside, discovery sweeps, remote access from outside, default device passwords, TFTP writes | MITRE ATT&CK for ICS; IEC 62443 SR 5.1, SR 6.2 |
| OT operations via Zeek | 6 Sigma rules: BACnet device restart or silenced, BACnet objects changed, BACnet alarm settings changed, BACnet point out of service, S7 program download or upload, S7 CPU identity or mode read | ATT&CK for ICS T0816, T0814, T0843, T0845, T0836, T0838, T0878, T0835, T0888, T0868 |
| OT host detection | 14 Sigma rules for plant Windows and Linux hosts (Sysmon, Security, PowerShell, AppLocker, WDAC, Defender): remote access tools, PLC scanners, USB storage, project file and S7 library tampering, unsigned drivers, industrial services stopped, logs cleared, passwords reset | ATT&CK for ICS and its mitigations ([ICS-COVERAGE.md](../ICS-COVERAGE.md)) |
| Honeywell Experion (C300/C200/ACE) | 6 rules following CISA ICSA-21-278-04, -23-194-06, -25-205-03 | ATT&CK for ICS T0886, T0866, T0843; vendor advisories |
| Flood and DoS detection | 17 rate rules: ICMP, SYN, UDP floods, amplification, fragment floods, IPv6 RA floods, floods at controller ports | ATT&CK T1498.001, T1498.002, T1499.001, T1499.004, T1046; ICS T0814 |
| Layer 2 attack detection | Zeek script + 5 Sigma rules: ARP poisoning, address takeover, MAC flooding, software-set MACs, ARP sweeps | ATT&CK T1557.002, T1040, T1498, T1018; ICS T0830, T0842, T0846.002 |
| Endpoint detection | 18 Sigma rules on Elastic Agent logs (9 also tagged for ATT&CK for ICS): credential theft, web shells, encoded PowerShell, LOLBins, persistence, defence evasion, ransomware precursors | MITRE ATT&CK Enterprise (below) |
| File scanning | 13 YARA rules in Strelka: web shells, Mimikatz, loaders, PowerShell cradles; TRITON and SCADA attack modules | ATT&CK T1505.003, T1003, T1059, T1620, T1685 and more; ICS T0821, T0880, T0858, T0843, T0846 |
| Asset inventory | Devices, roles, vendor/model/firmware from EtherNet/IP and BACnet, card maker, names from DHCP and NTLM; passive only | NIST CSF ID.AM; IEC 62443 SR 7.8; NIST SP 800-82 |
| Traffic map and baseline | Who talks to whom per protocol and zone; after learning, new devices, control commands and conversations become alerts | ATT&CK for ICS T0886, T1692.001, T0846; NIST CSF DE.AE; IEC 62443 zones and conduits |
| Published advisories | JPCERT/CC, JVN, JVN iPedia, CISA ICS (CSAF), CISA KEV, matched against devices, scan findings and the site's product list | NIST CSF ID.RA; IEC 62443-2-3 patch management |
| Vulnerability scanning | Greenbone/OpenVAS, findings dashboard, reports, findings into the platform and tickets | NIST CSF ID.RA; IEC 62443 SR 7.6 |
| Rule factory | CISA KEV remote-code-execution flaws drafted into Suricata, Sigma and YARA rules with tests, as pull requests | Detection engineering; ATT&CK T1190 |
| Deception | OpenCanary honeypot; each contact becomes an alert and a ticket | MITRE Engage; ATT&CK discovery and lateral movement |
| Case management | DFIR-IRIS: one ticket per medium or higher alert | NIST CSF RS.MA, RS.AN; NIST SP 800-61 |
| Threat hunting | Jupyter + Spark notebooks, td_hunt library | NIST CSF DE.AE |
| Detection validation | 22 rules (20 of 43 Sigma, 2 Suricata) paired with Atomic Red Team tests in `platform/detections/validation.yml`, the rest with manual tests; lab runner and alert checker; validation layer: 24 techniques green (rule and paired test), 10 yellow, 8 blue (no test exists, validated manually), 275 red (tests exist, no rule) ([docs/attack/](../attack/README.md#validation-with-atomic-red-team)) | MITRE ATT&CK via Atomic Red Team |
| ATT&CK coverage | Every Suricata, Sigma and YARA rule tagged with ATT&CK techniques, checked against MITRE's data; ATT&CK Navigator layers generated from the tags ([docs/attack/](../attack/README.md)) | MITRE ATT&CK Enterprise and ICS |
| AI analyst assistance | 4 platform skills + 26 community skills | Analyst workflow |

## MITRE ATT&CK Enterprise coverage

Tagged in the rule files: 42 Enterprise techniques (ATT&CK 20.1). The full list per tactic, with every rule, and the ATT&CK Navigator layers for showing it are in [docs/attack/README.md](../attack/README.md). The community rule sets on the platform add much wider coverage.

| Tactic | Technique | TechDetechtives rule |
| --- | --- | --- |
| Initial Access | T1190 Exploit Public-Facing Application | PHP-CGI injection CVE-2024-4577 and CVE-2012-1823 (Suricata); web server or PHP starts a shell (Linux, Windows); rule factory drafts |
| Initial Access | T1566.001 Spearphishing Attachment | Office application starting a script interpreter |
| Execution | T1059.001 PowerShell | Encoded command with hidden window; Base64 decode and invoke; PowerShell user agent (Suricata); download cradles and encoded launchers (YARA) |
| Execution | T1059.003 / T1059.004 Windows and Unix shell | Web server starts a shell; Linux reverse shell; download piped into a shell; PHP reverse shell (YARA) |
| Execution | T1059.005 / T1059.007 Visual Basic, JavaScript | HTA, VBS or JS dropper using WScript.Shell (YARA) |
| Execution | T1047 WMI | WMI provider host spawning a script interpreter |
| Execution | T1204.002 Malicious File | Office application starting a script interpreter; shortcut starting a script interpreter (YARA) |
| Persistence | T1505.003 Web Shell | Web server starts a shell; web shell requests (Suricata); web shell and PHP reverse shell files (YARA) |
| Persistence | T1053.005 Scheduled Task | Scheduled task running a script or user-writable file |
| Persistence / Privilege Escalation | T1543.003 Windows Service | Service created to run a script or user-writable file |
| Stealth | T1027, T1027.010, T1140 Obfuscation, Decode | Encoded PowerShell; certutil decode; Base64 decode and invoke |
| Stealth | T1218.005 / T1218.010 mshta, regsvr32 | mshta or regsvr32 running a remote script |
| Stealth | T1620 Reflective Code Loading | Program carrying a ReflectiveLoader (YARA) |
| Defense Impairment | T1685 Disable or Modify Tools | Microsoft Defender switched off or excluded; script switching off AMSI (YARA) |
| Defense Impairment | T1685.005 Clear Windows Event Logs | Event logs cleared from the command line |
| Credential Access | T1003, T1003.001, T1003.002, T1003.003 OS Credential Dumping | Mimikatz (YARA); LSASS dump through comsvcs.dll; credential registry hives saved; Active Directory database extraction |
| Credential Access / Collection | T1557.002 ARP Cache Poisoning | Layer 2: two cards claim one address; address taken over; unasked ARP answers |
| Discovery | T1018, T1040 | ARP sweeps, new cards; MAC flooding |
| Discovery | T1046 Network Service Discovery | Fast port scan from one address (Suricata) |
| Command and Control | T1105 Ingress Tool Transfer | certutil download; download piped into a shell; PowerShell download cradle (YARA) |
| Command and Control | T1568 Dynamic Resolution | DNS query for a dynamic DNS domain (Suricata) |
| Command and Control | T1219 Remote Access Tools | Remote access tool started (TeamViewer, AnyDesk, VNC and others) |
| Initial Access / Lateral Movement | T1133, T1021.005, T1078.001 | Remote access ports and VNC screens crossing into the plant; default passwords on device web pages (Suricata) |
| Command and Control | T1071.004 DNS | Very long DNS names (Suricata) |
| Impact | T1489 Service Stop | Industrial software service or process stopped |
| Impact | T1490 Inhibit System Recovery | Backups or recovery options destroyed |
| Impact | T1498, T1498.001, T1498.002 Network Denial of Service | MAC flooding; ICMP, UDP and fragment floods; reflection and amplification (Suricata) |
| Impact | T1499.001, T1499.004 Endpoint Denial of Service | SYN floods and IPv6 router advertisement floods; LAND packets (Suricata) |

ATT&CK 20 split Defense Evasion into Stealth and Defense Impairment, and moved "Disable or Modify Tools" and "Clear Windows Event Logs" to T1685 and T1685.005 (formerly T1562.001 and T1070.001).

## MITRE ATT&CK for ICS coverage

Tagged in the rule files: 52 of the 104 ICS techniques and sub-techniques (ATT&CK for ICS 20.1); the main ones are below, the full list in [docs/attack/README.md](../attack/README.md#ics-coverage-by-tactic), and the open ones, with the reasons and the ICS mitigations each rule backs up, in [ICS-COVERAGE.md](../ICS-COVERAGE.md). In version 20 MITRE replaced T0839 Module Firmware with T1693.002 and T0855 Unauthorized Command Message with T1692.001; the rules use the new IDs.

| Technique | Rules |
| --- | --- |
| T0816 Device Restart/Shutdown | Modbus restart communications; DNP3 cold and warm restart, restart reported by an outstation; CIP Identity reset; IEC 104 reset process; BACnet device restart (Sigma) |
| T0858 Change Operating Mode | S7 PLC stop and start; DNP3 stop, start and initialize application; CIP stop service; script that stops a PLC (YARA) |
| T0809 Data Destruction | S7 program block deleted; DNP3 file deleted; DNP3 initialize data |
| T1693.002 Modify Firmware: Module Firmware | Modbus firmware replacement (function 125) |
| T0843 Program Download | Modbus UMAS (90), Modicon (126) and Concept (40) programming functions; DNP3 configuration activated; program code sent to an Experion controller; S7 program download and BACnet objects written (Sigma); script that loads a PLC program (YARA) |
| T0845 Program Upload | S7 program uploaded from a PLC (Sigma) |
| T0836 Modify Parameter | Modbus Write File Record; DNP3 configuration saved; CIP network settings changed; BACnet objects changed (Sigma) |
| T0814 Denial of Service | Modbus force listen-only; flood at controller ports (1900314); BACnet device told to stop communicating (Sigma) |
| T1691.002 Block Operational Technology Message: Reporting Message | DNP3 unsolicited reporting disabled |
| T1692.001 Unauthorized Message: Command Message, T0848 Rogue Master | Modbus write from outside; Modbus broadcast write; DNP3 controls, CIP tag writes and attribute sets, S7 writes and IEC 104 commands from outside |
| T0806 Brute Force I/O | Burst of Modbus writes from one address |
| T0801, T0802 Monitor Process State, Automated Collection | Modbus and DNP3 reads and IEC 104 general interrogation from outside |
| T0838, T0878, T0835 Modify Alarm Settings, Alarm Suppression, Manipulate I/O Image | BACnet alarm settings written; BACnet point taken out of service (Sigma) |
| T0823, T1694.001, T1693.001, T0869.001 | VNC screen served to outside; default device password; TFTP write to a device; very long DNS names |
| T0861 Point & Tag Identification, T0868 Detect Operating Mode | CIP controller tag list read; S7 CPU identity or operating mode read (Sigma) |
| T0846.001, T0846.002 Port Scan, Broadcast Discovery | Industrial port sweep; EtherNet/IP List Identity over UDP; fast port scan; ARP sweep (Sigma) |
| T0822 External Remote Services | Remote access tool started on a plant host (Sigma); remote access ports reached from outside |
| T0847 Replication Through Removable Media | USB storage connected (Sigma) |
| T0863, T0865 User Execution, Spearphishing Attachment | AppLocker, WDAC and Defender blocks; Office starting a script (Sigma) |
| T0873, T0874 Project File Infection, Hooking | Engineering project file written by an unexpected program; S7 communication library replaced (Sigma) |
| T0851, T0872, T0881, T0892 | Unsigned driver; logs cleared; industrial services stopped; password of another account reset (Sigma) |
| T1701.001 to T1701.003 Command and Scripting Interpreter | Encoded PowerShell, shells, PowerShell reaching controller ports (Sigma) |
| T0830 Adversary-in-the-Middle, T0842 Network Sniffing | Layer 2: ARP poisoning, address takeover, MAC flooding (Sigma) |
| T0888 Remote System Information Discovery | Modbus Read Device ID and Report Server ID; EtherNet/IP List Identity from outside |
| T0846 Remote System Discovery | Metasploit SCADA modules named in a file (YARA); industrial scanners and PLC libraries run on a host (Sigma) |
| T0883 Internet Accessible Device | OT boundary: industrial protocol port reached from outside (TCP, UDP) |
| T0886 Remote Services | Experion engineering port reached from outside; Experion engineering connection |
| T0866 Exploitation of Remote Services | Experion folder traversal (CVE-2021-38399 pattern) |
| T0867 Lateral Tool Transfer | DNP3 file transfer opened with an outstation |
| T0869, T0869.002 Standard Application Layer Protocol | Industrial protocol leaving the monitored network; MQTT to an outside broker |
| T0821 Modify Controller Tasking / T0880 Loss of Safety | TRITON framework files (YARA) |

Also watched, outside the rule tags: in the network inventory T0846 Remote System Discovery (new device) and T1692.001 (a station that never sent control commands now does).

## OT protocol coverage

Ten industrial protocols are decoded by Suricata or Zeek; about fifteen more are recognised by port and watched at the network boundary. Full detail: [DETECTION-COVERAGE.md](../DETECTION-COVERAGE.md).

| Protocol | Vendors | Suricata | Zeek | TechDetechtives rules |
| --- | --- | --- | --- | --- |
| Modbus/TCP incl. UMAS | Schneider Electric and most others | Decoded | Decoded | Listen-only, restart, firmware, programming, broadcast and outside writes, write bursts, ID queries |
| DNP3 | Utilities; GE, ABB, SEL, Schneider | Decoded | Decoded | Restarts, stop/start, unsolicited disabled, file and configuration operations, controls from outside |
| EtherNet/IP, CIP | Rockwell / Allen-Bradley, Omron | Decoded | Decoded | Reset, stop, network settings changed, writes from outside, tag list reads, List Identity |
| S7comm, S7comm-plus | Siemens | Fixed bytes | Decoded | PLC stop, start, block delete, writes from outside; program download and upload; CPU identity and mode reads |
| IEC 60870-5-104 | ABB, Siemens, Schneider | Fixed bytes | No | Reset process command; commands from outside |
| BACnet/IP | Honeywell, Johnson Controls, Siemens | No | Decoded | Device restarted or silenced; objects and files changed; alarm settings changed; points out of service |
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
6. **Coverage on one page** (5 min): the ATT&CK and ATT&CK for ICS Navigator layers ([docs/attack/](../attack/README.md)) or the tables above, and the framework alignment (NIST CSF 2.0, IEC 62443).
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
