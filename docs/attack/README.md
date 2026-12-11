# ATT&CK coverage of the TechDetechtives rules

Every TechDetechtives Suricata, Sigma and YARA rule carries the MITRE ATT&CK techniques it detects (Enterprise or ICS). The files here are generated from those tags by `scripts/attack_layers.py`; do not edit them by hand. `scripts/verify.sh repo` and the detection rules workflow fail when they are out of date.

| File | Domain | ATT&CK version | Techniques |
| --- | --- | --- | --- |
| [techdetechtives-enterprise.json](techdetechtives-enterprise.json) | Enterprise | 20.1 | 42 |
| [techdetechtives-ics.json](techdetechtives-ics.json) | ICS | 20.1 | 52 |
| [techdetechtives-validation.json](techdetechtives-validation.json) | Enterprise, validation status ([below](#validation-with-atomic-red-team)) | 20.1 | 317 |

## Opening a layer

1. Go to https://mitre-attack.github.io/attack-navigator/ (or your own copy of the ATT&CK Navigator).
2. Choose **Open Existing Layer**, then **Upload from local**, and pick one of the JSON files above.
3. Covered techniques are coloured by the number of rules that carry them; hover over one to see the rules.

The layers are written for ATT&CK version 20. A Navigator that offers another version asks whether to upgrade the layer; the technique IDs carry over unless MITRE has retired one.

## How the tags are written

| Rules | Where the tag is | Example |
| --- | --- | --- |
| Suricata (`platform/detections/suricata/`) | `metadata:` pairs, Emerging Threats style, one tactic and technique pair per technique | `mitre_tactic_id TA0107, mitre_tactic_name Inhibit_Response_Function, mitre_technique_id T0816, mitre_technique_name Device_Restart/Shutdown` |
| Sigma (`platform/detections/sigma/`) | `tags:`; a rule with any ATT&CK for ICS technique also carries `attack.ics`, and may carry Enterprise techniques beside it when the behaviour is the same on an engineering workstation | `attack.execution`, `attack.t1059.001`, `attack.ics`, `attack.t1701.001` |
| YARA (`platform/detections/yara/`) | `meta:` | `mitre_attack = "T1505.003"`, `mitre_domain = "enterprise"` |

`platform/tests/test_attack_tags.py` checks every tag against MITRE's data in `platform/detections/attack/` (written by `scripts/attack_data.py`): the technique exists in that domain and is not deprecated or revoked, names match, and each tactic belongs to its technique. The rule factory (`rulefactory/`) tags the rules it drafts the same way.

A technique counted here means at least one rule looks for it, not that every way of carrying it out is detected. The community rule sets on the platform add much wider coverage.

## Enterprise coverage by tactic

### Initial Access (TA0001)

| Technique | Name | Rules |
| --- | --- | --- |
| T1078.001 | Valid Accounts: Default Accounts | Suricata 1900178: OT Device - Web sign-in with a well-known default password (HTTP Basic) |
| T1133 | External Remote Services | Suricata 1900176: OT Boundary - Remote access port (SSH, Telnet, RDP, VNC, TeamViewer, AnyDesk) reached from outside the monitored network |
| T1190 | Exploit Public-Facing Application | Suricata 1900401: Exploit - PHP-CGI argument injection with a soft hyphen (CVE-2024-4577); Suricata 1900402: Exploit - PHP-CGI option injection turns on remote code (CVE-2012-1823 family); Sigma: Web Server or PHP Starts a Shell on Linux; Sigma: Web Server or PHP Starts a Shell on Windows |
| T1566.001 | Phishing: Spearphishing Attachment | Sigma: Office Application Starting a Script Interpreter |

### Execution (TA0002)

| Technique | Name | Rules |
| --- | --- | --- |
| T1047 | Windows Management Instrumentation | Sigma: WMI Provider Host Spawning a Script Interpreter |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Sigma: Scheduled Task Created to Run a Script or a User-Writable File |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Suricata 1900002: Hunting - PowerShell user agent in an HTTP request; Sigma: PowerShell Script Decodes Base64 and Invokes the Result; Sigma: PowerShell Encoded Command With Hidden Window; Sigma: Web Server or PHP Starts a Shell on Windows; YARA: TechDetechtives_Script_Base64_Decode_And_Invoke; YARA: TechDetechtives_PowerShell_Download_And_Run; YARA: TechDetechtives_PowerShell_Encoded_Launcher |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Sigma: Web Server or PHP Starts a Shell on Windows |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Sigma: Download Piped Directly Into a Shell; Sigma: Reverse Shell Command Line on Linux; Sigma: Web Server or PHP Starts a Shell on Linux; YARA: TechDetechtives_PHP_Reverse_Shell |
| T1059.005 | Command and Scripting Interpreter: Visual Basic | YARA: TechDetechtives_Script_Runs_Command_Through_WScript_Shell |
| T1059.007 | Command and Scripting Interpreter: JavaScript | YARA: TechDetechtives_Script_Runs_Command_Through_WScript_Shell |
| T1204.002 | User Execution: Malicious File | Sigma: Office Application Starting a Script Interpreter; YARA: TechDetechtives_Shortcut_Starts_Script_Interpreter |

### Persistence (TA0003)

| Technique | Name | Rules |
| --- | --- | --- |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Sigma: Scheduled Task Created to Run a Script or a User-Writable File |
| T1078.001 | Valid Accounts: Default Accounts | Suricata 1900178: OT Device - Web sign-in with a well-known default password (HTTP Basic) |
| T1133 | External Remote Services | Suricata 1900176: OT Boundary - Remote access port (SSH, Telnet, RDP, VNC, TeamViewer, AnyDesk) reached from outside the monitored network |
| T1505.003 | Server Software Component: Web Shell | Suricata 1900403: Web Shell - Operating system command in a request parameter; Suricata 1900404: Web Shell - PHP code that runs commands sent in a request body; Sigma: Web Server or PHP Starts a Shell on Linux; Sigma: Web Server or PHP Starts a Shell on Windows; YARA: TechDetechtives_Webshell_Request_Driven_Execution; YARA: TechDetechtives_PHP_Reverse_Shell |
| T1543.003 | Create or Modify System Process: Windows Service | Sigma: Service Created to Run a Script or a User-Writable File |

### Privilege Escalation (TA0004)

| Technique | Name | Rules |
| --- | --- | --- |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Sigma: Scheduled Task Created to Run a Script or a User-Writable File |
| T1078.001 | Valid Accounts: Default Accounts | Suricata 1900178: OT Device - Web sign-in with a well-known default password (HTTP Basic) |
| T1543.003 | Create or Modify System Process: Windows Service | Sigma: Service Created to Run a Script or a User-Writable File |

### Stealth (TA0005)

| Technique | Name | Rules |
| --- | --- | --- |
| T1027 | Obfuscated Files or Information | Sigma: PowerShell Encoded Command With Hidden Window |
| T1027.010 | Obfuscated Files or Information: Command Obfuscation | YARA: TechDetechtives_PowerShell_Encoded_Launcher |
| T1078.001 | Valid Accounts: Default Accounts | Suricata 1900178: OT Device - Web sign-in with a well-known default password (HTTP Basic) |
| T1140 | Deobfuscate/Decode Files or Information | Sigma: certutil Used to Download or Decode a File; Sigma: PowerShell Script Decodes Base64 and Invokes the Result; YARA: TechDetechtives_Script_Base64_Decode_And_Invoke |
| T1218.005 | System Binary Proxy Execution: Mshta | Sigma: mshta or regsvr32 Running Script From a Remote Address |
| T1218.010 | System Binary Proxy Execution: Regsvr32 | Sigma: mshta or regsvr32 Running Script From a Remote Address |
| T1620 | Reflective Code Loading | YARA: TechDetechtives_Program_Exports_ReflectiveLoader |

### Defense Impairment (TA0112)

| Technique | Name | Rules |
| --- | --- | --- |
| T1685 | Disable or Modify Tools | Sigma: Microsoft Defender Protection Switched Off or Excluded; YARA: TechDetechtives_Script_Disables_AMSI |
| T1685.005 | Disable or Modify Tools: Clear Windows Event Logs | Sigma: Windows Event Logs Cleared From the Command Line; Sigma: Windows Security or System Log Cleared (Event) |

### Credential Access (TA0006)

| Technique | Name | Rules |
| --- | --- | --- |
| T1003 | OS Credential Dumping | YARA: TechDetechtives_Credential_Tool_Mimikatz_Text |
| T1003.001 | OS Credential Dumping: LSASS Memory | Sigma: LSASS Memory Dump Through comsvcs.dll |
| T1003.002 | OS Credential Dumping: Security Account Manager | Sigma: Credential Registry Hives Saved to a File |
| T1003.003 | OS Credential Dumping: NTDS | Sigma: Active Directory Database Extraction |
| T1040 | Network Sniffing | Sigma: Many New Network Cards Within a Minute (MAC Flooding) |
| T1557.002 | Adversary-in-the-Middle: ARP Cache Poisoning | Sigma: One Address Claimed by Two Network Cards (ARP Poisoning); Sigma: Address Taken Over by Another Network Card; Sigma: Unasked ARP Answers or One Card Claiming Many Addresses |

### Discovery (TA0007)

| Technique | Name | Rules |
| --- | --- | --- |
| T1018 | Remote System Discovery | Sigma: Layer 2 Change Worth a Look (New Card, Software-Set Address or ARP Sweep) |
| T1040 | Network Sniffing | Sigma: Many New Network Cards Within a Minute (MAC Flooding) |
| T1046 | Network Service Discovery | Suricata 1900311: Flood - TCP SYN flood or fast port scan from one address |

### Lateral Movement (TA0008)

| Technique | Name | Rules |
| --- | --- | --- |
| T1021.005 | Remote Services: VNC | Suricata 1900177: OT Boundary - VNC screen session served to outside the monitored network (any port) |

### Collection (TA0009)

| Technique | Name | Rules |
| --- | --- | --- |
| T1557.002 | Adversary-in-the-Middle: ARP Cache Poisoning | Sigma: One Address Claimed by Two Network Cards (ARP Poisoning); Sigma: Address Taken Over by Another Network Card; Sigma: Unasked ARP Answers or One Card Claiming Many Addresses |

### Command and Control (TA0011)

| Technique | Name | Rules |
| --- | --- | --- |
| T1071.004 | Application Layer Protocol: DNS | Suricata 1900180: OT Boundary - Very long DNS name looked up (DNS tunnel or data in queries) |
| T1105 | Ingress Tool Transfer | Sigma: certutil Used to Download or Decode a File; Sigma: Download Piped Directly Into a Shell; YARA: TechDetechtives_PowerShell_Download_And_Run |
| T1219 | Remote Access Tools | Sigma: Remote Access Tool Started (Plant Network Access From Outside) |
| T1568 | Dynamic Resolution | Suricata 1900001: Policy - DNS query for dynamic DNS domain (duckdns.org) |

### Impact (TA0040)

| Technique | Name | Rules |
| --- | --- | --- |
| T1489 | Service Stop | Sigma: Industrial Software Service or Process Stopped From the Command Line |
| T1490 | Inhibit System Recovery | Sigma: Backups or Recovery Options Destroyed |
| T1498 | Network Denial of Service | Sigma: Many New Network Cards Within a Minute (MAC Flooding) |
| T1498.001 | Network Denial of Service: Direct Network Flood | Suricata 1900301: Flood - ICMP echo (ping) flood or sweep from one address; Suricata 1900302: Flood - ICMP echo (ping) flood at one host; Suricata 1900303: Flood - Oversized pings repeated from one address; Suricata 1900306: Flood - ICMP destination unreachable flood at one host; Suricata 1900307: Flood - ICMPv6 echo (ping) flood at one host; Suricata 1900321: Flood - UDP flood from one address; Suricata 1900322: Flood - UDP flood at one host; Suricata 1900325: Flood - Fragmented packets flooding one host |
| T1498.002 | Network Denial of Service: Reflection Amplification | Suricata 1900304: Flood - ICMP echo replies flooding one host (reflection); Suricata 1900305: Flood - Ping sent to the broadcast address; Suricata 1900323: Flood - Large DNS answers flooding one host (amplification); Suricata 1900324: Flood - Large replies from reflector services flooding one host (amplification) |
| T1499.001 | Endpoint Denial of Service: OS Exhaustion Flood | Suricata 1900308: Flood - IPv6 router advertisement flood; Suricata 1900311: Flood - TCP SYN flood or fast port scan from one address; Suricata 1900312: Flood - TCP SYN flood at one host |
| T1499.004 | Endpoint Denial of Service: Application or System Exploitation | Suricata 1900313: Flood - Packet with the same source and destination address (LAND) |

## ICS coverage by tactic

### Initial Access (TA0108)

| Technique | Name | Rules |
| --- | --- | --- |
| T0822 | External Remote Services | Suricata 1900176: OT Boundary - Remote access port (SSH, Telnet, RDP, VNC, TeamViewer, AnyDesk) reached from outside the monitored network; Suricata 1900177: OT Boundary - VNC screen session served to outside the monitored network (any port); Sigma: Remote Access Tool Started (Plant Network Access From Outside) |
| T0847 | Replication Through Removable Media | Sigma: Removable Storage Connected to a Windows Host |
| T0848 | Rogue Master | Suricata 1900133: OT DNP3 - Select (control) from outside the monitored network; Suricata 1900134: OT DNP3 - Direct Operate (control) from outside the monitored network; Suricata 1900135: OT DNP3 - Direct Operate without acknowledgement (control) from outside the monitored network; Suricata 1900145: OT CIP - Tag written (Write Tag service) from outside the monitored network; Suricata 1900146: OT CIP - Attribute set (Set Attribute Single) from outside the monitored network; Suricata 1900154: OT S7 - Write Variable from outside the monitored network; Suricata 1900162: OT IEC 104 - Control command (type 45 to 64) from outside the monitored network |
| T0865 | Spearphishing Attachment | Sigma: Office Application Starting a Script Interpreter |
| T0866 | Exploitation of Remote Services | Suricata 1900182: OT Honeywell Experion - Folder traversal in a request to a controller (CVE-2021-38399 pattern); Suricata 1900183: OT Honeywell Experion - Folder traversal (forward slashes) in a request to a controller (CVE-2021-38399 pattern) |
| T0883 | Internet Accessible Device | Suricata 1900171: OT Boundary - Industrial protocol port reached from outside the monitored network; Suricata 1900172: OT Boundary - Industrial protocol (UDP) from outside the monitored network |
| T0886 | Remote Services | Suricata 1900181: OT Honeywell Experion - Controller engineering port reached from outside the monitored network; Suricata 1900186: OT Honeywell Experion - Engineering connection to a controller (first from this address today) |

### Execution (TA0104)

| Technique | Name | Rules |
| --- | --- | --- |
| T0821 | Modify Controller Tasking | YARA: TechDetechtives_OT_Triton_Framework_Files |
| T0823 | Graphical User Interface | Suricata 1900177: OT Boundary - VNC screen session served to outside the monitored network (any port) |
| T0858 | Change Operating Mode | Suricata 1900123: OT DNP3 - Stop Application sent to an outstation; Suricata 1900125: OT DNP3 - Initialize Application; Suricata 1900126: OT DNP3 - Start Application; Suricata 1900142: OT CIP - Stop service; Suricata 1900151: OT S7 - PLC STOP command; Suricata 1900152: OT S7 - PLC start or restart command; YARA: TechDetechtives_OT_Script_Stops_Or_Reprograms_Controller |
| T0863 | User Execution | Sigma: Office Application Starting a Script Interpreter; Sigma: AppLocker Blocked a Program, Script or Installer; Sigma: Microsoft Defender Detected Malware or Blocked an Attack Surface Reduction Action; Sigma: Windows Defender Application Control Blocked a File |
| T0874 | Hooking | Sigma: Siemens S7 Communication Library Replaced or Renamed |
| T1701.001 | Command and Scripting Interpreter: PowerShell | Sigma: PowerShell Opening a Connection to an Industrial Protocol Port; Sigma: PowerShell Script Decodes Base64 and Invokes the Result; Sigma: PowerShell Encoded Command With Hidden Window; Sigma: Web Server or PHP Starts a Shell on Windows |
| T1701.002 | Command and Scripting Interpreter: Windows Command Shell | Sigma: Web Server or PHP Starts a Shell on Windows |
| T1701.003 | Command and Scripting Interpreter: Unix Shell | Sigma: Download Piped Directly Into a Shell; Sigma: Reverse Shell Command Line on Linux; Sigma: Web Server or PHP Starts a Shell on Linux |

### Persistence (TA0110)

| Technique | Name | Rules |
| --- | --- | --- |
| T0873 | Project File Infection | Sigma: Engineering Project File Written by an Unexpected Program; Sigma: Siemens S7 Communication Library Replaced or Renamed |
| T0873.001 | Project File Infection: Siemens Project File Format | Sigma: Engineering Project File Written by an Unexpected Program |
| T1693.001 | Modify Firmware: System Firmware | Suricata 1900179: OT Device - File written to a device over TFTP (firmware or configuration upload) |
| T1693.002 | Modify Firmware: Module Firmware | Suricata 1900106: OT Modbus - Firmware replacement function 125 |
| T1694.001 | Insecure Credentials: Default Credentials | Suricata 1900178: OT Device - Web sign-in with a well-known default password (HTTP Basic) |

### Privilege Escalation (TA0111)

| Technique | Name | Rules |
| --- | --- | --- |
| T0874 | Hooking | Sigma: Siemens S7 Communication Library Replaced or Renamed |

### Evasion (TA0103)

| Technique | Name | Rules |
| --- | --- | --- |
| T0851 | Rootkit | Sigma: Unsigned Driver Loaded |
| T0858 | Change Operating Mode | Suricata 1900123: OT DNP3 - Stop Application sent to an outstation; Suricata 1900125: OT DNP3 - Initialize Application; Suricata 1900126: OT DNP3 - Start Application; Suricata 1900142: OT CIP - Stop service; Suricata 1900151: OT S7 - PLC STOP command; Suricata 1900152: OT S7 - PLC start or restart command; YARA: TechDetechtives_OT_Script_Stops_Or_Reprograms_Controller |
| T0872 | Indicator Removal on Host | Sigma: Windows Event Logs Cleared From the Command Line; Sigma: Windows Security or System Log Cleared (Event) |
| T0894 | System Binary Proxy Execution | Sigma: mshta or regsvr32 Running Script From a Remote Address |
| T1692.001 | Unauthorized Message: Command Message | Suricata 1900110: OT Modbus - Write sent to the broadcast unit (every device on the line); Suricata 1900111: OT Modbus - Write from outside the monitored network; Suricata 1900133: OT DNP3 - Select (control) from outside the monitored network; Suricata 1900134: OT DNP3 - Direct Operate (control) from outside the monitored network; Suricata 1900135: OT DNP3 - Direct Operate without acknowledgement (control) from outside the monitored network; Suricata 1900145: OT CIP - Tag written (Write Tag service) from outside the monitored network; Suricata 1900146: OT CIP - Attribute set (Set Attribute Single) from outside the monitored network; Suricata 1900154: OT S7 - Write Variable from outside the monitored network; Suricata 1900162: OT IEC 104 - Control command (type 45 to 64) from outside the monitored network |

### Discovery (TA0102)

| Technique | Name | Rules |
| --- | --- | --- |
| T0842 | Network Sniffing | Sigma: Many New Network Cards Within a Minute (MAC Flooding) |
| T0846 | Remote System Discovery | Sigma: Industrial Protocol Scanner or PLC Library Run on Linux; Sigma: Industrial Protocol Scanner or PLC Library Run on Windows; Sigma: PowerShell Opening a Connection to an Industrial Protocol Port; YARA: TechDetechtives_OT_Attack_Framework_SCADA_Modules |
| T0846.001 | Remote System Discovery: Port Scan | Suricata 1900311: Flood - TCP SYN flood or fast port scan from one address; Suricata 1900175: OT Discovery - Many connection attempts to industrial ports from one address (sweep or port scan) |
| T0846.002 | Remote System Discovery: Broadcast Discovery | Suricata 1900148: OT EtherNet/IP - List Identity over UDP (device discovery, first from this address today); Sigma: Layer 2 Change Worth a Look (New Card, Software-Set Address or ARP Sweep) |
| T0888 | Remote System Information Discovery | Suricata 1900103: OT Modbus - Read Device Identification (inventory or reconnaissance); Suricata 1900104: OT Modbus - Report Server ID (inventory or reconnaissance); Suricata 1900144: OT EtherNet/IP - List Identity from outside the monitored network; Sigma: Industrial Protocol Scanner or PLC Library Run on Linux; Sigma: Industrial Protocol Scanner or PLC Library Run on Windows; Sigma: Siemens S7 CPU Identification or Operating Mode Read |

### Lateral Movement (TA0109)

| Technique | Name | Rules |
| --- | --- | --- |
| T0843 | Program Download | Suricata 1900105: OT Modbus - Schneider Electric UMAS function 90 (programming and engineering access); Suricata 1900107: OT Modbus - Modicon programming function 126; Suricata 1900108: OT Modbus - Concept programming function 40; Suricata 1900130: OT DNP3 - Configuration activated on an outstation; Suricata 1900184: OT Honeywell Experion - Windows program code sent to a controller (library download, CVE-2021-38397 if unplanned); Suricata 1900185: OT Honeywell Experion - ELF program code sent to a controller (library download, CVE-2021-38397 if unplanned); Sigma: BACnet Objects Created, Deleted or Files Written; Sigma: Siemens S7 Program Downloaded to or Uploaded From a PLC; YARA: TechDetechtives_OT_Script_Stops_Or_Reprograms_Controller |
| T0866 | Exploitation of Remote Services | Suricata 1900182: OT Honeywell Experion - Folder traversal in a request to a controller (CVE-2021-38399 pattern); Suricata 1900183: OT Honeywell Experion - Folder traversal (forward slashes) in a request to a controller (CVE-2021-38399 pattern) |
| T0867 | Lateral Tool Transfer | Suricata 1900129: OT DNP3 - File transfer opened with an outstation; Suricata 1900179: OT Device - File written to a device over TFTP (firmware or configuration upload) |
| T0886 | Remote Services | Suricata 1900181: OT Honeywell Experion - Controller engineering port reached from outside the monitored network; Suricata 1900186: OT Honeywell Experion - Engineering connection to a controller (first from this address today) |
| T1694.001 | Insecure Credentials: Default Credentials | Suricata 1900178: OT Device - Web sign-in with a well-known default password (HTTP Basic) |

### Collection (TA0100)

| Technique | Name | Rules |
| --- | --- | --- |
| T0801 | Monitor Process State | Suricata 1900113: OT Modbus - Read from outside the monitored network (process values collected); Suricata 1900136: OT DNP3 - Read (poll) from outside the monitored network (process values collected) |
| T0802 | Automated Collection | Suricata 1900113: OT Modbus - Read from outside the monitored network (process values collected); Suricata 1900136: OT DNP3 - Read (poll) from outside the monitored network (process values collected); Suricata 1900163: OT IEC 104 - General interrogation (C_IC_NA_1) from outside the monitored network |
| T0830 | Adversary-in-the-Middle | Sigma: One Address Claimed by Two Network Cards (ARP Poisoning); Sigma: Address Taken Over by Another Network Card; Sigma: Unasked ARP Answers or One Card Claiming Many Addresses |
| T0845 | Program Upload | Sigma: Siemens S7 Program Downloaded to or Uploaded From a PLC |
| T0861 | Point & Tag Identification | Suricata 1900147: OT CIP - Controller tag list read (Symbol object browsed, first from this address today); Suricata 1900163: OT IEC 104 - General interrogation (C_IC_NA_1) from outside the monitored network |
| T0868 | Detect Operating Mode | Sigma: Siemens S7 CPU Identification or Operating Mode Read |

### Command and Control (TA0101)

| Technique | Name | Rules |
| --- | --- | --- |
| T0869 | Standard Application Layer Protocol | Suricata 1900173: OT Boundary - Industrial protocol leaving the monitored network |
| T0869.001 | Standard Application Layer Protocol: DNS | Suricata 1900180: OT Boundary - Very long DNS name looked up (DNS tunnel or data in queries) |
| T0869.002 | Standard Application Layer Protocol: Publish/Subscribe Protocols | Suricata 1900174: OT Boundary - MQTT connection to a broker outside the monitored network |

### Inhibit Response Function (TA0107)

| Technique | Name | Rules |
| --- | --- | --- |
| T0809 | Data Destruction | Suricata 1900124: OT DNP3 - Initialize Data (outstation data reset); Suricata 1900128: OT DNP3 - File deleted on an outstation; Suricata 1900153: OT S7 - Program block deleted from a PLC |
| T0814 | Denial of Service | Suricata 1900314: Flood - Connection flood at an industrial controller port; Suricata 1900101: OT Modbus - Force Listen Only Mode (device stops answering); Sigma: BACnet Device Told to Restart or Stop Communicating |
| T0816 | Device Restart/Shutdown | Suricata 1900102: OT Modbus - Restart Communications Option; Suricata 1900121: OT DNP3 - Cold Restart sent to an outstation; Suricata 1900122: OT DNP3 - Warm Restart sent to an outstation; Suricata 1900132: OT DNP3 - Outstation reports that it has restarted; Suricata 1900141: OT CIP - Reset service (device restart or return to factory settings); Suricata 1900161: OT IEC 104 - Reset Process command (C_RP_NA_1); Sigma: BACnet Device Told to Restart or Stop Communicating |
| T0835 | Manipulate I/O Image | Sigma: BACnet Point Taken Out of Service |
| T0838 | Modify Alarm Settings | Sigma: BACnet Alarm or Event Settings Changed |
| T0851 | Rootkit | Sigma: Unsigned Driver Loaded |
| T0878 | Alarm Suppression | Sigma: BACnet Alarm or Event Settings Changed |
| T0881 | Service Stop | Sigma: Industrial Software Service or Process Stopped From the Command Line |
| T0892 | Change Credential | Sigma: Password of Another Account Reset |
| T1691.002 | Block Operational Technology Message: Reporting Message | Suricata 1900127: OT DNP3 - Unsolicited reporting disabled (outstation stops reporting events) |
| T1693.001 | Modify Firmware: System Firmware | Suricata 1900179: OT Device - File written to a device over TFTP (firmware or configuration upload) |
| T1693.002 | Modify Firmware: Module Firmware | Suricata 1900106: OT Modbus - Firmware replacement function 125 |

### Impair Process Control (TA0106)

| Technique | Name | Rules |
| --- | --- | --- |
| T0806 | Brute Force I/O | Suricata 1900112: OT Modbus - Rapid repeated writes from one address (brute force of an output or set point) |
| T0836 | Modify Parameter | Suricata 1900109: OT Modbus - Write File Record; Suricata 1900131: OT DNP3 - Configuration saved on an outstation; Suricata 1900143: OT CIP - Network settings changed (Set Attribute on the TCP/IP Interface object); Sigma: BACnet Objects Created, Deleted or Files Written |
| T1692.001 | Unauthorized Message: Command Message | Suricata 1900110: OT Modbus - Write sent to the broadcast unit (every device on the line); Suricata 1900111: OT Modbus - Write from outside the monitored network; Suricata 1900133: OT DNP3 - Select (control) from outside the monitored network; Suricata 1900134: OT DNP3 - Direct Operate (control) from outside the monitored network; Suricata 1900135: OT DNP3 - Direct Operate without acknowledgement (control) from outside the monitored network; Suricata 1900145: OT CIP - Tag written (Write Tag service) from outside the monitored network; Suricata 1900146: OT CIP - Attribute set (Set Attribute Single) from outside the monitored network; Suricata 1900154: OT S7 - Write Variable from outside the monitored network; Suricata 1900162: OT IEC 104 - Control command (type 45 to 64) from outside the monitored network |
| T1693.001 | Modify Firmware: System Firmware | Suricata 1900179: OT Device - File written to a device over TFTP (firmware or configuration upload) |
| T1693.002 | Modify Firmware: Module Firmware | Suricata 1900106: OT Modbus - Firmware replacement function 125 |

### Impact (TA0105)

| Technique | Name | Rules |
| --- | --- | --- |
| T0880 | Loss of Safety | YARA: TechDetechtives_OT_Triton_Framework_Files |

## ICS techniques with no TechDetechtives rule

52 of 104 ICS techniques and sub-techniques have a rule; these 52 do not. Why each one is open, and what the platform offers instead, is in [ICS-COVERAGE.md](../ICS-COVERAGE.md).

| Tactic | Techniques without a rule |
| --- | --- |
| Initial Access (7 of 12 covered) | T0817 Drive-by Compromise, T0819 Exploit Public-Facing Application, T0860 Wireless Compromise, T0862 Supply Chain Compromise, T0864 Transient Cyber Asset |
| Execution (8 of 15 covered) | T0834 Native API, T0871 Execution through API, T0895 Autorun Image, T1701 Command and Scripting Interpreter, T1701.004 Visual Basic, T1701.005 Python, T1701.006 JavaScript |
| Persistence (5 of 10 covered) | T0859 Valid Accounts, T0889 Modify Program, T1693 Modify Firmware, T1694 Insecure Credentials, T1694.002 Hardcoded Credentials |
| Privilege Escalation (1 of 2 covered) | T0890 Exploitation for Privilege Escalation |
| Evasion (5 of 9 covered) | T0820 Exploitation for Evasion, T0849 Masquerading, T1692 Unauthorized Message, T1692.002 Reporting Message |
| Discovery (5 of 8 covered) | T0840 Network Connection Enumeration, T0846.003 Multicast Discovery, T0887 Wireless Sniffing |
| Lateral Movement (5 of 11 covered) | T0843.001 Download All, T0843.002 Online Edit, T0843.003 Program Append, T0859 Valid Accounts, T1694 Insecure Credentials, T1694.002 Hardcoded Credentials |
| Collection (6 of 11 covered) | T0811 Data from Information Repositories, T0852 Screen Capture, T0877 I/O Image, T0887 Wireless Sniffing, T0893 Data from Local System |
| Command and Control (3 of 5 covered) | T0884 Connection Proxy, T0885 Commonly Used Port |
| Inhibit Response Function (12 of 20 covered) | T0800 Activate Firmware Update Mode, T1691 Block Operational Technology Message, T1691.001 Command Message, T1693 Modify Firmware, T1695 Block Communications, T1695.001 Serial COM, T1695.002 Ethernet, T1695.003 Wi-Fi |
| Impair Process Control (5 of 8 covered) | T1692 Unauthorized Message, T1692.002 Reporting Message, T1693 Modify Firmware |
| Impact (1 of 12 covered) | T0813 Denial of Control, T0815 Denial of View, T0826 Loss of Availability, T0827 Loss of Control, T0828 Loss of Productivity and Revenue, T0829 Loss of View, T0831 Manipulation of Control, T0832 Manipulation of View, T0837 Loss of Protection, T0879 Damage to Property, T0882 Theft of Operational Information |

## Validation with Atomic Red Team

[techdetechtives-validation.json](techdetechtives-validation.json) colours every Enterprise technique that has a TechDetechtives rule or an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test for Windows or Linux (commit `a0e3f9bc69fe`, index in `platform/detections/attack/atomics.json`). A test counts as paired when `platform/detections/validation.yml` names it for one of the technique's rules and expects an alert. Hover over a technique to see the rules and tests, or the number of tests for a gap. How to run the tests: [DETECTION-VALIDATION.md](../DETECTION-VALIDATION.md#atomic-red-team).

| Colour | Meaning | Techniques |
| --- | --- | --- |
| green (`#31a354`) | Rule and a paired Atomic Red Team test | 24 |
| yellow (`#fdd835`) | Rule; Atomic Red Team tests exist but none is paired | 10 |
| blue (`#6baed6`) | Rule; no Atomic Red Team test for the technique: validate manually | 8 |
| red (`#e34a33`) | Atomic Red Team tests exist; no TechDetechtives rule (gap) | 275 |

Sigma rules with a paired Atomic Red Team test that expects an alert: 20 of 43. Sigma rules marked `atomic: none` (tests exist for their techniques, none fits): 3. Yellow techniques are those whose only rules are such Sigma rules, or Suricata and YARA rules: Atomic Red Team tests rarely send traffic or files the sensor can read.

### Largest gaps (top 40 by number of Atomic Red Team tests)

| Technique | Name | Tactics | Tests (Windows / Linux) |
| --- | --- | --- | --- |
| T1112 | Modify Registry | Persistence, Defense Impairment | 92 / 0 |
| T1082 | System Information Discovery | Discovery | 29 / 8 |
| T1552.001 | Unsecured Credentials: Credentials In Files | Credential Access | 10 / 21 |
| T1548.002 | Abuse Elevation Control Mechanism: Bypass User Account Control | Privilege Escalation | 28 / 0 |
| T1087.002 | Account Discovery: Domain Account | Discovery | 23 / 2 |
| T1686 | Disable or Modify System Firewall | Defense Impairment | 12 / 13 |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | 21 / 0 |
| T1552.004 | Unsecured Credentials: Private Keys | Credential Access | 7 / 10 |
| T1218 | System Binary Proxy Execution | Stealth | 16 / 0 |
| T1218.011 | System Binary Proxy Execution: Rundll32 | Stealth | 16 / 0 |
| T1529 | System Shutdown/Reboot | Impact | 6 / 10 |
| T1069.002 | Permission Groups Discovery: Domain Groups | Discovery | 14 / 1 |
| T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | Credential Access | 14 / 1 |
| T1070.003 | Indicator Removal: Clear Command History | Stealth | 4 / 10 |
| T1222.002 | File and Directory Permissions Modification: Linux and Mac Permissions | Defense Impairment | 0 / 14 |
| T1055 | Process Injection | Privilege Escalation, Stealth | 13 / 0 |
| T1560.001 | Archive Collected Data: Archive via Utility | Collection | 7 / 5 |
| T1690 | Prevent Command History Logging | Defense Impairment | 2 / 10 |
| T1070.004 | Indicator Removal: File Deletion | Stealth | 7 / 4 |
| T1135 | Network Share Discovery | Discovery | 9 / 2 |
| T1218.007 | System Binary Proxy Execution: Msiexec | Stealth | 11 / 0 |
| T1518.001 | Software Discovery: Security Software Discovery | Discovery | 9 / 2 |
| T1027.009 | Obfuscated Files or Information: Embedded Payloads | Stealth | 10 / 0 |
| T1027.017 | Obfuscated Files or Information: SVG Smuggling | Stealth | 10 / 0 |
| T1057 | Process Discovery | Discovery | 9 / 1 |
| T1087.001 | Account Discovery: Local Account | Discovery | 4 / 6 |
| T1098 | Account Manipulation | Persistence, Privilege Escalation | 10 / 0 |
| T1201 | Password Policy Discovery | Discovery | 5 / 5 |
| T1205.002 | Traffic Signaling: Socket Filters | Persistence, Stealth, Command and Control | 10 / 0 |
| T1218.013 | System Binary Proxy Execution: Mavinject | Stealth | 10 / 0 |
| T1546.008 | Event Triggered Execution: Accessibility Features | Persistence, Privilege Escalation | 10 / 0 |
| T1548.001 | Abuse Elevation Control Mechanism: Setuid and Setgid | Privilege Escalation | 0 / 10 |
| T1614.001 | System Location Discovery: System Language Discovery | Discovery | 6 / 4 |
| T1685.001 | Disable or Modify Tools: Disable or Modify Windows Event Log | Defense Impairment | 10 / 0 |
| T1685.003 | Disable or Modify Tools: Modify or Spoof Tool UI | Defense Impairment | 10 / 0 |
| T1016 | System Network Configuration Discovery | Discovery | 8 / 1 |
| T1070.006 | Indicator Removal: Timestomp | Stealth | 5 / 4 |
| T1078.003 | Valid Accounts: Local Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | 4 / 5 |
| T1083 | File and Directory Discovery | Discovery | 6 / 3 |
| T1546 | Event Triggered Execution | Persistence, Privilege Escalation | 9 / 0 |

## ATT&CK data

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. See [NOTICE.md](../../NOTICE.md).
