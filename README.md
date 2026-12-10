<p align="center"><img src="branding/banner.png" width="460" alt="TechDetechtives"></p>

# TechDetechtives

A detection and threat-hunting platform for IT and OT networks: network and host monitoring, alerting, hunting and case management, vulnerability scanning, passive asset inventory and deception, with a notebook and Spark workbench for deeper analysis. Everything runs on your own machines.

TechDetechtives is a **modified deployment built on Security Onion**, combined with an analytics workbench **derived from HELK**. It is an independent project, not affiliated with or endorsed by Security Onion Solutions, LLC or the HELK authors. See [NOTICE.md](NOTICE.md) and [MODIFICATIONS.md](MODIFICATIONS.md).

Version 1.1.0.

## Features

| Part | Folder | What it does | Built on | Licence |
| --- | --- | --- | --- | --- |
| Platform overlay | `platform/` | Login banner and console overview page, and the TechDetechtives Sigma, Suricata and YARA rule sets (endpoint threats, OT protocols, floods, web attacks, layer 2), applied to an installed Security Onion; optional Zeek layer 2 watch | Security Onion 3.x (not copied here) | Overlay files: MIT. Security Onion itself: Elastic License 2.0 |
| Analytics workbench | `analytics/` | Jupyter and Spark container, hunting notebooks, `td_hunt` helper library | HELK (modified) | GPL-3.0 |
| Ticketing | `ticketing/` | Installs DFIR-IRIS on your own machine and opens a ticket for every platform alert at medium severity or above | DFIR-IRIS (fetched at install, not copied here) | Forwarder: MIT. DFIR-IRIS itself: LGPL-3.0 |
| Vulnerability scanning | `vulnerability/` | Installs Greenbone (OpenVAS); vulnerability dashboard and reports pages, findings into the platform, tickets for findings | Greenbone Community Edition (fetched at install, not copied here) | Connector: MIT. Greenbone itself: AGPL-3.0 and GPL-2.0 |
| Network inventory | `network/` | Devices, traffic map, industrial operations and changes since a learned baseline, built from the platform's sensor records; published advisories (JPCERT/CC, JVN, CISA) matched against devices and scan findings; sends nothing to the monitored network | Original | MIT |
| Honeypot | `honeypot/` | A decoy machine: every contact with its fake services becomes a platform alert and a ticket | OpenCanary (installed into a container at install, not copied here) | Shipper: MIT. OpenCanary itself: BSD 3-Clause |
| Rule factory | `rulefactory/` | Turns newly exploited remote-code-execution flaws (CISA KEV) into tested Suricata, Sigma and YARA rules proposed as pull requests; raises a DFIR-IRIS alert when the scanner finds one on your hosts | Original; drafts from public exploit templates (Nuclei, MIT) | MIT |
| Threat intelligence | `intel/` | Block lists, threat feeds and community rule sets mirrored for use without internet access (bundle and import for isolated networks); turns them into the platform's Zeek intel file (alerts on a match), firewall and DNS block lists, and a lookup database with optional online checks (AbuseIPDB, GreyNoise, VirusTotal, OTX, MISP) | Original; feeds and rule sets fetched at run time, each under its own terms (see `intel/sources.yml`) | MIT |
| Analyst skills | `skills/` | Guidance files for an AI assistant: 4 written for this platform, 26 selected from a community library | Community cybersecurity skills library (selected documents copied, unchanged) | TechDetechtives skills: MIT. Community skills: Apache-2.0 |
| Scripts and docs | `scripts/`, `docs/` | Install, verify, fetch upstream | Original | MIT |

The full feature map, with MITRE ATT&CK (Enterprise and ICS), OT protocol and framework alignment and a suggested demo flow, is in [docs/demo/README.md](docs/demo/README.md).

Security Onion's code and image are **not** in this repository, and neither are DFIR-IRIS, Greenbone or OpenCanary. You install Security Onion from its official ISO or installer, and TechDetechtives customizes that installation through the customization points Security Onion provides, which keeps upgrades working and keeps the licences separate. The only upstream material copied here is the selection of skill documents in `skills/community/` and a few public test files listed in [NOTICE.md](NOTICE.md).

## Architecture

![TechDetechtives design](docs/images/TechDetechtives-Design.png)

Three kinds of machine: the **platform** (a SecON* 3.x manager with the TechDetechtives overlay), the **analytics machine** (workbench, ticketing, vulnerability scanning, network inventory), and a separate **honeypot machine**. The analytics and honeypot machines reach the platform only through its Elasticsearch API, with a read-only key or append-only keys. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the design and data flows.

## Install

Install Base-Platform(Security Onion3.x) first, then follow **[docs/INSTALL.md](docs/INSTALL.md)**: machine roles and sizing, prerequisites, each step in order, keys, verification with `scripts/verify.sh`, upgrade, revert and troubleshooting. In short:

```bash
# on the SecON manager
sudo scripts/install.sh platform && sudo scripts/verify.sh platform
sudo platform/create-readonly-key.sh --allow-ip <analytics machine IP>

# on the analytics machine (each part followed by scripts/verify.sh <part>)
scripts/install.sh analytics
scripts/install.sh ticketing --name <name> --ip <address>
scripts/install.sh vulnerability --name <name> --ip <address>
scripts/install.sh network --name <name> --ip <address>

# on the honeypot machine
scripts/install.sh honeypot && scripts/verify.sh honeypot
```

To try the notebooks without a platform, leave `TD_ES_HOST` empty and run `scripts/install.sh analytics` alone: the workbench then runs on bundled synthetic sample data. To build a complete test lab on VMware ESXi, follow [lab/README.md](lab/README.md).

## Documentation

| Document | Contents |
| --- | --- |
| [docs/INSTALL.md](docs/INSTALL.md) | Installation, verification, upgrade, revert, troubleshooting |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Design, data flows, security posture |
| [docs/DETECTION-COVERAGE.md](docs/DETECTION-COVERAGE.md) | Rule sets, OT protocols decoded and not decoded, floods, layer 2 watch, what the sensor cannot see, turning on more community rules |
| [docs/attack/README.md](docs/attack/README.md) | MITRE ATT&CK coverage per tactic and ATT&CK Navigator layers, generated from the rule tags |
| [docs/THREAT-INTEL.md](docs/THREAT-INTEL.md) | Open-source rule sets, threat feeds and reputation services: licences, what runs offline, exploit prevention layers |
| [docs/DETECTION-VALIDATION.md](docs/DETECTION-VALIDATION.md) | Validating rules in a lab with Atomic Red Team and single commands |
| [docs/FIELD-MAPPING.md](docs/FIELD-MAPPING.md) | HELK field names mapped to the platform's ECS names |
| [docs/demo/README.md](docs/demo/README.md) | Feature map, ATT&CK and framework alignment, demo flow, known limitations |
| [MODIFICATIONS.md](MODIFICATIONS.md) | What TechDetechtives changes in and adds to an installed Security Onion, and how to revert it |
| Component guides | [ticketing](ticketing/README.md), [vulnerability](vulnerability/README.md), [network](network/README.md), [honeypot](honeypot/README.md), [rule factory](rulefactory/README.md), [threat intelligence](intel/README.md), [skills](skills/README.md), [branding](branding/README.md), [lab](lab/README.md) |

## Container images

Each release publishes the images to the GitHub Container Registry, built by [`.github/workflows/images.yml`](.github/workflows/images.yml) from this repository. Tags follow the release (`1.0.0`, `1.0`); `latest` is set only by full releases. The installers build the images locally, so a site without registry access needs nothing from it.

| Image | Licence |
| --- | --- |
| `ghcr.io/techdetechtives/analytics` | GPL-3.0 (derived from HELK) |
| `ghcr.io/techdetechtives/forwarder` | MIT |
| `ghcr.io/techdetechtives/vuln-connector` | MIT |
| `ghcr.io/techdetechtives/netmap` | MIT |
| `ghcr.io/techdetechtives/honeypot-shipper` | MIT |
| `ghcr.io/techdetechtives/opencanary` | BSD-3-Clause (OpenCanary, unmodified) |

## Limits

- **Detects, does not block.** The sensor receives a mirrored copy of traffic; it alerts and records, and cannot stop or shape traffic.
- **OT monitoring is passive.** Proprietary industrial protocols (Honeywell CDA, ABB, Emerson, Yokogawa and others) are seen as connections, not decoded. See [docs/DETECTION-COVERAGE.md](docs/DETECTION-COVERAGE.md).
- **Validate detections in a lab before production use** ([docs/DETECTION-VALIDATION.md](docs/DETECTION-VALIDATION.md)).

## Licence

See [NOTICE.md](NOTICE.md) and [LICENSE](LICENSE). Two limits come from the Elastic License 2.0 and apply to anyone running this: the platform may not be offered to third parties as a hosted or managed service, and its licence-key features may not be altered or bypassed.
