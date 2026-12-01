# Notices

TechDetechtives combines original work with seven upstream projects, refers to an eighth, includes a few public test files from two more sources (section 8), and uses MITRE ATT&CK data (section 9). Each part keeps its own licence. This file is not legal advice.

## 1. Security Onion (platform base)

- Project: Security Onion, https://github.com/Security-Onion-Solutions/securityonion
- Copyright Security Onion Solutions, LLC
- Licence: Elastic License 2.0 (ELv2), full text in `licenses/Elastic-License-2.0.txt`
- Version this overlay was written against: 3.3.0 (commit in `upstream.lock`)

**This is a modified deployment.** TechDetechtives changes an installed Security Onion in the ways listed in `MODIFICATIONS.md`. Security Onion's source code and installation image are not included in this repository and are not redistributed by it.

What the Elastic License 2.0 requires of anyone using this:

- You may not provide the software to third parties as a hosted or managed service that gives them access to a substantial set of its features.
- You may not move, change, disable or circumvent the licence-key functionality, or remove or obscure functionality protected by it.
- You may not alter, remove or obscure any licensing, copyright or other notices of the licensor.
- If you distribute copies, recipients must receive the licence terms, and modified copies must carry prominent notices that they were modified.

**Trademarks.** "Security Onion" and the Security Onion logos are registered trademarks of Security Onion Solutions, LLC. TechDetechtives uses the name only to state what it is built on. TechDetechtives is not affiliated with, sponsored by or endorsed by Security Onion Solutions, LLC. The overlay leaves the platform's own logo, notices and licence screens in place.

Elasticsearch, Kibana and the other Elastic components shipped with the platform are also under the Elastic License 2.0. Suricata, Zeek and the other bundled tools keep their own licences.

## 2. HELK (analytics base)

- Project: HELK, "The Hunting ELK", https://github.com/Cyb3rWard0g/HELK
- Copyright Roberto Rodriguez (@Cyb3rWard0g) and contributors
- Licence: GNU General Public License v3.0, full text in `analytics/LICENSE` and `licenses/GPL-3.0.txt`
- Commit the derivation started from: see `upstream.lock`

**Everything under `analytics/` is a modified work derived from HELK and is licensed under GPL-3.0.** The modifications are listed in `MODIFICATIONS.md`, and the header of each file states that it was modified by TechDetechtives and when. If you distribute `analytics/` or a container image built from it, you must make the corresponding source available under the same licence.

TechDetechtives is not affiliated with or endorsed by the HELK authors.

## 3. DFIR-IRIS (ticketing)

- Project: DFIR-IRIS, https://github.com/dfir-iris/iris-web
- Copyright DFIR-IRIS and contributors
- Licence: GNU Lesser General Public License v3.0
- Version installed: see `upstream.lock`

DFIR-IRIS is installed unmodified. `ticketing/setup-iris.sh` fetches it from its own repository at install time into `ticketing/iris-web/`, where its licence file stays with it; its code is not included in this repository. The setup script supplies configuration only: generated secrets, a TLS certificate, a host name and a port. The TechDetechtives forwarder is a separate program that talks to DFIR-IRIS over its HTTP API.

TechDetechtives is not affiliated with or endorsed by the DFIR-IRIS project.

## 4. Greenbone Community Edition (vulnerability scanning)

- Project: Greenbone Community Edition, https://github.com/greenbone (OpenVAS scanner, gvmd, GSA and related components)
- Copyright Greenbone AG and contributors
- Licences: GNU Affero General Public License v3.0 for the manager and web interface, GNU General Public License v2.0 for the scanner. The container setup file comes from Greenbone's documentation, which is under Creative Commons Attribution-ShareAlike 4.0.
- Version installed: see `upstream.lock`

Greenbone is installed unmodified from its official container images. `vulnerability/setup-greenbone.sh` fetches its setup file at install time into `vulnerability/greenbone/` and adds a small generated override that publishes the web interface on the internal network; none of Greenbone's code or its setup file is included in this repository. The TechDetechtives connector is a separate program that reads scan results from Greenbone over its management protocol.

"Greenbone" and "OpenVAS" are trademarks of Greenbone AG. TechDetechtives is not affiliated with or endorsed by Greenbone AG.

## 5. Community cybersecurity skills (analyst skills)

- Project: https://github.com/mukul975/Anthropic-Cybersecurity-Skills
- Copyright 2026 mukul975 and contributors
- Licence: Apache License 2.0, full text in `licenses/Apache-2.0.txt` and in each copied skill folder
- Commit copied from: see `upstream.lock`

**A selection of this project's documents is included in this repository**, under `skills/community/`: for each of the skills named in `skills/selection.txt`, its `SKILL.md`, `LICENSE`, `references/` and `assets/` files. The files are unchanged; `skills/MANIFEST.sha256` records their checksums. The upstream `scripts/` folders and translations are not included. Apart from the test files listed in section 8 and the Atomic Red Team index below, this is the only upstream material copied into this repository.

The project is an independent community effort. It is not affiliated with Anthropic, and TechDetechtives is not affiliated with or endorsed by its authors or by Anthropic.

Atomic Red Team (https://github.com/redcanaryco/atomic-red-team), Copyright (c) 2018 Red Canary, Inc., MIT licence, full text in `licenses/MIT-atomic-red-team.txt`. `platform/detections/attack/atomics.json` holds the technique IDs, test names, test GUIDs and executors for Windows and Linux from Atomic Red Team's index files (`atomics/Indexes/Indexes-CSV/`) at the commit in `upstream.lock`, extracted by `scripts/atomic_index.py`. `platform/detections/validation.yml` and the lab plans in `lab/validation/` name tests from it. The test definitions themselves (commands, input arguments, prerequisites, payloads) and Invoke-AtomicRedTeam are not included; they are installed on the lab endpoint (`lab/windows/prepare-victim.ps1`, or `lab/validation/run-atomics.ps1 -Install`). TechDetechtives is not affiliated with or endorsed by Red Canary.

## 6. OpenCanary (honeypot)

- Project: OpenCanary, https://github.com/thinkst/opencanary
- Copyright (c) 2018, Thinkst Applied Research. All rights reserved.
- Licence: BSD 3-Clause, full text in `licenses/BSD-3-Clause-OpenCanary.txt`
- Version installed: see `upstream.lock`

OpenCanary is used unmodified. `honeypot/opencanary/Dockerfile` installs it from its own repository, at the pinned commit, into a container image built on your machine; none of its code is included in this repository. `honeypot/make_config.py` writes a settings file for it, and the TechDetechtives shipper is a separate program that only reads the log file OpenCanary writes.

TechDetechtives is not affiliated with or endorsed by Thinkst Applied Research. Their name is not used to promote this project.

## 7. Original TechDetechtives work

Everything outside `analytics/`, `skills/community/`, the ATT&CK data in `platform/detections/attack/` (section 9), the Atomic Red Team index `platform/detections/attack/atomics.json` (section 5) and the test files listed in section 8 (the platform overlay, rules, ticket forwarder, vulnerability connector and dashboard, honeypot shipper and setup, the skills under `skills/techdetechtives/`, scripts and documentation) is original work, Copyright (c) 2026 TechDetechtives, under the MIT licence in `LICENSE`.

The TechDetechtives emblem in `branding/` was supplied by the project owner. It contains no other organisation's logo.

## 8. Test files from other sources

These files are included only so that tests run without a network connection. None of them is part of what is installed.

- `rulefactory/tests/fixtures/CVE-2021-44228.yaml` and `CVE-2022-26134.yaml`: Nuclei templates from https://github.com/projectdiscovery/nuclei-templates, Copyright (c) 2025 ProjectDiscovery, Inc., MIT licence, full text in `licenses/MIT-nuclei-templates.txt`. Copied unchanged.
- `network/tests/advisories/icsa-21-278-04.json`, `icsa-23-194-06.json` and `icsa-25-205-03.json`: CISA ICS advisories in CSAF format, from https://github.com/cisagov/CSAF, unchanged. `cisa-csaf-ot-feed-trimmed.json` is CISA's feed of those advisories, shortened to five entries. Works of the US government, not subject to copyright in the United States. TechDetechtives is not affiliated with or endorsed by CISA.

## 9. MITRE ATT&CK data

- Project: MITRE ATT&CK, https://attack.mitre.org, data from https://github.com/mitre-attack/attack-stix-data
- Copyright The MITRE Corporation
- Terms: ATT&CK Terms of Use, https://attack.mitre.org/resources/terms-of-use/
- Version used: the `version` field of each file below (Enterprise and ICS)

`platform/detections/attack/enterprise.json` and `ics.json` hold technique and tactic IDs and names extracted from MITRE's ATT&CK STIX data by `scripts/attack_data.py`. The Navigator layers and coverage table in `docs/attack/`, and the technique and tactic names in the rule tags, come from the same data. The licence that comes with the ATT&CK data reads:

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.
>
> "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE does not claim that ATT&CK lists every possible attacker behaviour, and covering ATT&CK techniques does not guarantee full defensive coverage. MITRE provides the data "as is", without warranty. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation. TechDetechtives is not affiliated with or endorsed by MITRE.

## How the parts are kept separate

The platform, the analytics workbench, the ticket forwarder, DFIR-IRIS, Greenbone, the vulnerability connector, OpenCanary and the honeypot shipper are separate programs. The workbench and the forwarder read from the platform only over its Elasticsearch HTTP API, with a read-only key, and the forwarder writes to DFIR-IRIS only over its HTTP API. No GPL-licensed code is combined with Elastic-licensed code, and no Elastic-licensed code is copied into this repository.
