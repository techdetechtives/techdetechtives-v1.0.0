# MITRE ATT&CK for ICS coverage

What the TechDetechtives rules cover of the [ATT&CK for ICS matrix](https://attack.mitre.org/matrices/ics/) (version 20.1), which of the [ICS mitigations](https://attack.mitre.org/versions/v20/mitigations/ics/) they back up, and why the rest is open. The per-technique list with every rule, and the ATT&CK Navigator layer, are generated from the rule tags: [attack/README.md](attack/README.md#ics-coverage-by-tactic). This page explains them; when the two disagree, the generated one is right.

A technique counted as covered means at least one rule looks for it, not that every way of carrying it out is detected.

## Summary

| | Before this change | Now |
| --- | --- | --- |
| ICS techniques and sub-techniques with a rule | 22 of 104 | 52 of 104 |
| Tactics with no rule at all | 1 of 12 (Privilege Escalation) | 0 of 12 |
| Rules that carry an ICS technique | 41 Suricata, 3 Sigma, 3 YARA | 62 Suricata, 34 Sigma, 3 YARA |

Where the added coverage comes from:

- **Network (Suricata, 12 new rules):** control commands from outside the monitored network for DNP3, CIP, S7 and IEC 104 (Rogue Master and Unauthorized Command Message, as rule 1900111 already did for Modbus); a burst of Modbus writes (Brute Force I/O); the controller tag list being read (Point & Tag Identification); EtherNet/IP device discovery over UDP and a sweep of industrial ports (Broadcast Discovery, Port Scan); MQTT to an outside broker (Publish/Subscribe Protocols). The fast port scan rule 1900311 now also carries Port Scan.
- **Network, more from the mirror port (Suricata, 8 rules):** Modbus and DNP3 reads and IEC 104 general interrogation from outside (Monitor Process State, Automated Collection); remote access ports (SSH, Telnet, RDP, VNC, TeamViewer, AnyDesk) reached from outside, and a VNC screen served to outside on any port (External Remote Services, Graphical User Interface); a device web page signed in to with a well-known default password (Default Credentials); a file written to a device over TFTP (System Firmware, Lateral Tool Transfer); very long DNS names (DNS).
- **Network (Sigma on Zeek, 3 rules):** an S7 CPU asked for its identity or operating mode (Detect Operating Mode); BACnet alarm limits, event enable or notification settings written (Modify Alarm Settings, Alarm Suppression); a BACnet point taken out of service (Manipulate I/O Image).
- **Plant hosts (Sigma, 14 rules):** Windows and Linux telemetry from operator stations, engineering workstations and historians, written against the ICS mitigations below.
- **Existing rules (Sigma, 14 rules):** behaviour that is the same on an engineering workstation as on an office PC now carries the ICS technique beside the Enterprise one: encoded PowerShell and shells (Command and Scripting Interpreter), Office starting a script (Spearphishing Attachment, User Execution), log clearing (Indicator Removal on Host), mshta and regsvr32 (System Binary Proxy Execution), ARP poisoning (Adversary-in-the-Middle), MAC flooding (Network Sniffing) and ARP sweeps (Broadcast Discovery).

## Host rules for plant machines

These run on the logs of the Windows and Linux machines in the plant. Most of them are quiet on a well-kept plant host and noisy on an office PC: deploy them to the plant's host group, or tune them per group.

| Rule | Reports | Telemetry | ICS technique | Mitigation it backs up |
| --- | --- | --- | --- | --- |
| Remote Access Tool Started | TeamViewer, AnyDesk, RustDesk, VNC, Splashtop, ScreenConnect and others starting or installing | Process start (Sysmon 1 or Elastic Defend) | T0822 External Remote Services | M0935, M0942, M0918 |
| Industrial Protocol Scanner or PLC Library Run (Windows, Linux) | nmap industrial scripts, plcscan, s7scan, mbtget, snap7, pymodbus, pycomm3 on a command line | Process start | T0846, T0888 | M0938, M0930 |
| PowerShell Opening a Connection to an Industrial Protocol Port | Sockets or Test-NetConnection to 102, 502, 2404, 20000, 44818, 47808 | PowerShell 4104 (Script Block Logging) | T1701.001, T0846 | M0938, M0942 |
| AppLocker Blocked a Program, Script or Installer | Events 8004, 8007, 8022, 8025 | AppLocker channels | T0863 User Execution | M0938 Execution Prevention |
| Windows Defender Application Control Blocked a File | Event 3077 | CodeIntegrity Operational | T0863 | M0938, M0945 |
| Microsoft Defender Detected Malware or Blocked an ASR Action | Events 1116, 1121 | Defender Operational | T0863 | M0949, M0938 |
| Removable Storage Connected | USB disks and phones (event 6416) | Security, Audit PNP Activity | T0847 Replication Through Removable Media | M0934, M0942, M0928 |
| Engineering Project File Written by an Unexpected Program | STEP 7, TIA Portal, Studio 5000, RSLogix, Control Expert, CODESYS project files written by anything but the vendor software or Explorer | File creation (Sysmon 11) | T0873, T0873.001 Project File Infection | M0945, M0947, M0922 |
| Siemens S7 Communication Library Replaced or Renamed | s7otbxdx.dll written outside a Siemens installer; s7otbxsx.dll created (Stuxnet's rename) | File creation (Sysmon 11) | T0874 Hooking, T0873 | M0944, M0945 |
| Unsigned Driver Loaded | A kernel driver without a valid signature | Driver load (Sysmon 6) | T0851 Rootkit | M0945, M0946 |
| Windows Security or System Log Cleared (Event) | Events 1102 and 104, however the log was cleared | Security, System | T0872 Indicator Removal on Host | M0947, M0922 |
| Industrial Software Service or Process Stopped | sc, net, taskkill or PowerShell stopping OPC servers, historians, SCADA and HMI software (the EKANS list) | Process start | T0881 Service Stop | M0922, M0926, M0947 |
| Password of Another Account Reset | Event 4724 | Security, Audit User Account Management | T0892 Change Credential | M0918, M0926, M0927 |

Settings the plant hosts need for these, beyond process start events: Sysmon with file creation (11, including the project extensions and the two S7 library names), image and driver loads (6, 7); PowerShell Script Block Logging; audit policy for Plug and Play events and User Account Management; and the AppLocker, CodeIntegrity and Defender Operational channels collected by Elastic Agent.

**Wazuh.** The rules use Sigma's standard Windows field names (`EventID`, `Channel`, `CommandLine`, `Image`, `TargetFilename`, `ScriptBlockText`), which is what Elastic Agent and Sysmon deliver to the platform. Wazuh agents read the same event channels but store them as `data.win.system.eventID`, `data.win.eventdata.commandLine` and so on. Events collected by Wazuh need a field mapping to these names before the rules can match them; that mapping is not part of this repository.

## ICS mitigations and the rules that back them up

Mitigations are preventive; a rule cannot prove one is in place. What a rule can do is report when one is missing or has been got around. The table lists the mitigations where that is possible from network or host data. "Techniques with a rule" counts, of the techniques MITRE lists under the mitigation, those with at least one TechDetechtives rule.

| Mitigation | Techniques with a rule | Rules that report it missing or bypassed |
| --- | --- | --- |
| M0930 Network Segmentation | 24 of 39 | OT boundary rules 1900171 to 1900174, 1900176, 1900177, 1900180; reads from outside (1900113, 1900136, 1900163); control commands from outside (1900111, 1900133 to 1900135, 1900145, 1900146, 1900154, 1900162); Experion engineering port from outside (1900181) |
| M0937 Filter Network Traffic, M0807 Network Allowlists | 13 of 22, 17 of 32 | As above, plus the industrial port sweep (1900175) and the network inventory's "new conversation with a controller" |
| M0800 Authorization Enforcement, M0801 Access Management, M0804 Human User Authentication, M0813 Software Process and Device Authentication | 10 to 14 of 16 to 22 | Operations that should need authorisation: program download and upload, stop and start, restarts, firmware and TFTP writes, tag list reads, operating mode reads, BACnet alarm and out-of-service writes, rogue master rules |
| M0802 Communication Authenticity | 11 of 21 | Rogue master rules; layer 2 rules (ARP poisoning, address takeover) |
| M0814 Static Network Configuration | 8 of 11 | Layer 2 rules (new cards, software-set addresses, ARP sweeps); EtherNet/IP and S7 discovery rules |
| M0938 Execution Prevention | 5 of 12 | AppLocker, WDAC and Defender ASR blocks; encoded PowerShell; mshta and regsvr32; shells started by web servers |
| M0945 Code Signing, M0944 Restrict Library Loading, M0946 Boot Integrity | 9 of 16, 1 of 1, 2 of 3 | Unsigned driver; S7 library replaced; project file written by an unexpected program; WDAC blocks; Modbus firmware function 125; TFTP writes to devices |
| M0947 Audit | 10 of 20 | Logs cleared (event and command line); project files written; program downloads |
| M0934 Limit Hardware Installation, M0942 Disable or Remove Feature or Program | 1 of 1, 6 of 10 | Removable storage connected; remote access tools started |
| M0935 Limit Access to Resource Over Network, M0918 User Account Management, M0927 Password Policies, M0932 Multi-factor Authentication | 1 of 1, 4 of 6, 4 of 5, 2 of 3 | Remote access tools and remote access ports from outside; default passwords on device web pages; Experion engineering connections; password of another account reset |
| M0922 Restrict File and Directory Permissions, M0926 Privileged Account Management | 5 of 9, 4 of 7 | Industrial service stopped; logs cleared; project files written |
| M0949 Antivirus/Antimalware, M0917 User Training, M0921 Restrict Web-Based Content | 2 of 4, 2 of 4, 2 of 5 | Defender detections; Office starting a script |
| M0931 Network Intrusion Prevention | 8 of 10 | The platform detects and does not block (it listens on a mirror port). Every rule here is what an inline IPS would act on |

Mitigations that are physical, organisational or design choices, where a log shows nothing until something else has gone wrong, are not listed: M0805 Mechanical Protection Layers, M0806 Minimize Wireless Signal Propagation, M0810 Out-of-Band Communications Channel, M0811 Redundancy of Service, M0812 Safety Instrumented Systems, M0815 Watchdog Timers, M0816 Mitigation Limited or Not Effective, M0817 Supply Chain Management, M0913 Application Developer Guidance, M0919 Threat Intelligence Program, M0953 Data Backup and the encryption and confidentiality mitigations (M0803, M0808, M0809, M0941). Vulnerability scanning (M0916) and updates (M0951) are served by Greenbone and the network inventory's advisory matching, not by rules.

## What is still open, and why

The generated list of every technique without a rule is in [attack/README.md](attack/README.md#ics-techniques-with-no-techdetechtives-rule). Grouped by reason:

| Reason | Techniques | What the platform offers instead |
| --- | --- | --- |
| Outcomes, not actions. Impact techniques describe what happened to the process, not something a sensor sees being done | T0813, T0815, T0826, T0827, T0828, T0829, T0831, T0832, T0837, T0879, T0882 | The actions that lead to them (stop, program download, writes from outside, Denial of Service rules) |
| Radio and serial links. The sensor sees Ethernet only | T0860 Wireless Compromise, T0887 Wireless Sniffing, T1695.001 Serial COM, T1695.003 Wi-Fi | None. A serial or wireless gateway's Ethernet side is visible |
| Needs a baseline of the process or of normal conversations, not a fixed rule | T0877 I/O Image, T1692.002 Reporting Message, T1691.001 Command Message, T1695.002 Ethernet, T0859 Valid Accounts (reads from outside, alarm settings and out-of-service writes are covered; the same done from inside by an unusual station is not) | The network inventory reports a station that starts sending control commands and new conversations with a controller; process-value baselines are not built |
| Controller internals that the open decoders do not expose (firmware update mode, which kind of program download, controller passwords) | T0800, T0889, T0843.001, T0843.002, T0843.003, T0895, T1694.002 | Program Download (T0843), Module and System Firmware (T1693.002, TFTP writes) and Default Credentials (device web pages) rules see the operation, not its kind |
| IT techniques the community rule sets and the rule factory cover, without a TechDetechtives rule tagged for ICS | T0817, T0819, T0862, T0864, T0849, T0834, T0871, T0890, T0820, T0884, T0885, T0811, T0852, T0893, T0840, T1701.004 to T1701.006 | Emerging Threats Open and the platform's Sigma rules; the rule factory's exploit rules (Enterprise T1190); YARA rules for VBS and JavaScript droppers (tagged Enterprise, as YARA rules name one domain) |
| Not yet written | T0846.003 Multicast Discovery (PROFINET DCP Identify, decoded by Zeek) | Candidate for a Sigma rule on the Zeek PROFINET log |

Parent techniques whose sub-techniques are covered (T1691, T1692, T1693, T1694, T1695, T1701) are counted separately by MITRE and appear in the generated list.

## What was checked

- Every new and changed Suricata rule loads in Suricata, and `platform/tests/test_suricata_ot_engine.py` replays generated DNP3, CIP, S7, IEC 104, Modbus, MQTT, SSH, VNC, HTTP, TFTP, DNS and SYN sweep traffic through the engine: each must raise its rules and the look-alikes must not. CI runs it with Suricata 7.0.11.
- Every Sigma rule is evaluated against events that must and must not match (`platform/tests/test_detection_rules.py`) and has a validation entry: Atomic Red Team tests for the remote access, service stop and log clearing rules, and a single harmless command for the others ([DETECTION-VALIDATION.md](DETECTION-VALIDATION.md)).
- The field names of the Zeek-based rules (`s7.method` and `s7.szl_id` in `zeek.s7comm_read_szl`; `bacnet.pdu.service` and `bacnet.property` in `zeek.bacnet_property`) are those of the platform's ingest pipelines for the CISA ICSNPP S7comm and BACnet parsers, and the values are the ones those parsers write.
- None of this has run against a real plant's traffic or hosts yet: validate it in a lab first.

**Two existing CIP rules were fixed along the way.** Suricata's `cip_service` keyword compares the object class only for the Get and Set Attribute services, and reads at most two digits of each number (`src/detect-cipservice.c`, Suricata 7.0). So `cip_service:5,1` (rule 1900141, Identity reset) never matched, and `cip_service:16,245` (rule 1900143, TCP/IP Interface settings) meant class 24. 1900141 now matches the Reset service on any object, 1900143 matches the request path bytes, and the engine test above proves both.

## ATT&CK data

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. See [NOTICE.md](../NOTICE.md).
