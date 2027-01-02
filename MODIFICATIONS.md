# Modifications

This file is the prominent notice of modification required by the upstream licences.

TechDetechtives is a **modified deployment built on Security Onion** (Elastic License 2.0), with an analytics workbench **derived from HELK** (GPL-3.0). Security Onion's source code and installation image are not part of this repository. TechDetechtives changes an installed Security Onion only through the customization points Security Onion provides, as listed below, and every change can be reverted. Both console pages that TechDetechtives installs state that the deployment is modified and what it is built on.

## Changes to an installed Security Onion

### Files placed and settings changed by `platform/apply-overlay.sh apply`

Run on the manager node, through `sudo scripts/install.sh platform`.

| What changes | Where on the platform | How |
| --- | --- | --- |
| Login banner | `/opt/so/saltstack/local/salt/soc/files/soc/banner.md` | Replaced with the TechDetechtives banner, which states that the deployment is modified and built on Security Onion. The previous file is backed up. |
| Console overview page | `/opt/so/saltstack/local/salt/soc/files/soc/motd.md` | Replaced with the TechDetechtives overview: links to the analytics workbench, ticketing and vulnerability pages (`--jupyter-url`, `--tickets-url`, `--vuln-url`), the TechDetechtives emblem (an image loaded from this repository on GitHub, from an address given with `--brand-image-url`, or none), and the statement of modification. The previous file is backed up. |
| Sigma rules | `/nsm/rules/custom-local-repos/local-sigma` | 26 rule files added and committed (18 for endpoint threats, 3 for industrial protocols, 5 for layer 2 notices). |
| Suricata rules | `/nsm/rules/custom-local-repos/local-suricata` | 4 rule files added and committed: 2 general rules (`techdetechtives.rules`, SIDs 1900001 and 1900002), 40 industrial-protocol rules (`techdetechtives-ot.rules`, SIDs 1900101 to 1900186), 17 flood rules (`techdetechtives-flood.rules`, SIDs 1900301 to 1900325) and 4 web attack rules (`techdetechtives-web.rules`, SIDs 1900401 to 1900404). Rule files drafted by the rule factory (`techdetechtives-cve-*.rules`, SIDs 1900501 to 1900899) are delivered the same way once merged into the repository. |
| YARA rules | `/nsm/rules/custom-local-repos/local-yara` | 3 rule files (13 rules) added and committed. |
| Which rules are switched on at import | `/opt/so/saltstack/local/pillar/soc/soc_soc.sls`, settings `enabledSigmaRules` and `autoEnabledYaraRules` | The local Sigma and YARA rulesets are added to the platform's own lists (the same settings as Administration, Configuration in the console). Other settings in the file are kept; the file is rewritten in the platform's own format and the previous copy is backed up. What was added is recorded in `/nsm/backup/techdetechtives/settings/local_rules.state`. Skipped with `--no-auto-enable`. |
| Console state | | The platform's own `soc` Salt state is applied so that the console picks up the pages (skipped with `--no-salt`). |

The platform applies the switch-on setting the first time it imports a rule. Rules imported before the setting was in place stay disabled until they are enabled once in the console under Detections. `sudo platform/apply-overlay.sh rules` lists each rule's state; it only reads.

### Files placed and settings changed by `platform/apply-overlay.sh layer2 on`

Optional, and applied only by this command.

| What changes | Where on the platform | How |
| --- | --- | --- |
| A custom Zeek script | `/opt/so/saltstack/local/salt/zeek/policy/custom/techdetechtives/` (the folder Security Onion provides for custom Zeek scripts) | `l2-watch.zeek` and its loader are copied there. Original TechDetechtives work; no upstream code. |
| The list of scripts Zeek loads | `/opt/so/saltstack/local/pillar/zeek/soc_zeek.sls`, setting `zeek.config.local.load` | The list in effect is written with `custom/techdetechtives` added (the same setting as Administration, Configuration, zeek in the console). A local value replaces Security Onion's whole default list, so later changes to that default do not arrive while the watch is on; run `layer2 on` again after a platform upgrade. The list it started from is recorded in `/nsm/backup/techdetechtives/settings/zeek_load.state`, and the previous file is backed up. |
| Zeek | | Restarted by the platform's own Zeek Salt state so that it loads the script. Beforehand, the running Zeek is asked to read the script without running it (`zeek -a`); if it cannot, nothing is changed. Afterwards the command waits for Zeek to be running again and, if it is not within three minutes, switches the watch off and applies the Zeek state once more. |

### Keys and firewall entries

| Created by | What | Access |
| --- | --- | --- |
| `platform/create-readonly-key.sh` | Elasticsearch API key `techdetechtives-analytics-ro` (expires after 90 days by default) | `read` and `view_index_metadata` on `logs-*` and `so-*`, cluster `monitor`. Used by the workbench, the ticket forwarder, the network inventory and the rule factory's exposure check. |
| `platform/create-ingest-key.sh` | API key `techdetechtives-vulnerability-ingest` (365 days by default) | Append only, to `logs-greenbone.results-*` |
| `platform/create-ingest-key.sh --for honeypot` | API key `techdetechtives-honeypot-ingest` | Append only, to `logs-opencanary.*` |
| `platform/create-ingest-key.sh --for network` | API key `techdetechtives-network-ingest` | Append only, to `logs-netmap.*` |
| Any of these with `--allow-ip ADDRESS` | Firewall | The address is added to the `elasticsearch_rest` host group (port 9200) with `so-firewall includehost`, then `so-firewall apply`. |

Data written with the ingest keys goes to the data streams `logs-greenbone.results-techdetechtives`, `logs-opencanary.alerts-techdetechtives` and `logs-netmap.alerts-techdetechtives`, which the platform creates on first use.

### Not changed

Security Onion's source code, container images, logo, licence notices, licence-key functionality and Pro features. Sensor, storage and other platform settings are left to the platform's own console.

### How to revert

- `sudo platform/apply-overlay.sh revert` restores the previous console pages from `/nsm/backup/techdetechtives/`, removes the TechDetechtives rule files from the local rule repositories, takes out of the two rule settings exactly what apply recorded adding, and switches the layer 2 watch off if it is on. Detections the console has already imported stay in the console, switched on, until they are disabled on its Detections page; revert says how many are still on and prints the steps. `--dry-run` shows what it would do.
- `sudo platform/apply-overlay.sh layer2 off` removes the Zeek script and takes its entry out of the Zeek load list, removing the local value when nothing else differs from the platform's default.
- Each key script prints the command that deletes its key: `so-elasticsearch-query _security/api_key -XDELETE -d '{"name":"<key name>"}'`.
- Firewall entries are removed from the `elasticsearch_rest` host group under Administration, Configuration, firewall, hostgroups in the console.

## Changes relative to HELK

Everything under `analytics/` is a modified work derived from HELK, "The Hunting ELK" (https://github.com/Cyb3rWard0g/HELK, Copyright Roberto Rodriguez and contributors, GPL-3.0), modified by TechDetechtives in 2026. Each derived file carries the same notice in its header.

| HELK | TechDetechtives |
| --- | --- |
| Ships its own Elasticsearch, Logstash, Kibana, Nginx, Kafka, KSQL, ElastAlert | Removed. The platform provides collection, storage, alerting and the console. |
| Spark master and worker containers | Removed. Spark runs in local mode in the notebook container; `TD_SPARK_MASTER` can point at an external cluster. Spark's driver is bound to the container's loopback address and its web interface is off. |
| Jupyter image based on `cyb3rward0g/jupyter-hunter`, with PostgreSQL and a Hive metastore | Rebuilt on `python:3.11-slim-bookworm` with JupyterLab and PySpark from PyPI. No PostgreSQL or Hive. |
| Reads Elasticsearch through the Spark connector with the `elastic` user | Reads through the Python client with a read-only API key, then hands the data to pandas and Spark (`td_hunt`). The Compose file passes the platform's address to the container (`extra_hosts`), looked up on the host by the installer. |
| Field names from HELK's Logstash pipeline (`process_parent_name`, `user_logon_id`) | ECS field names as stored by the platform. See `docs/FIELD-MAPPING.md`. |
| `demos/read_elasticsearch_via_spark.ipynb` | Reworked as `01_connect_and_explore.ipynb` |
| `demos/basic_event_log_analysis_pandas.ipynb` | Reworked as `02_process_creation_hunt.ipynb`; adds decoding of encoded PowerShell |
| `demos/security_sysmon_sql_join.ipynb` | Reworked as `03_logon_to_process_sql_join.ipynb` |
| `tutorials/06-Intro_pyspark_graphframes_sysmon.ipynb` | Reworked as `04_process_tree_graph.ipynb`; NetworkX instead of GraphFrames |
| Sample data set captured from an attack simulation | Replaced by small synthetic sample data written for this project |
| Sigma notebooks, Kibana dashboards, Logstash pipelines | Not carried over. Detections run on the platform. |

## What TechDetechtives adds alongside

These parts run on their own machines and modify no upstream code. They reach the platform only through its Elasticsearch API, with the keys listed above.

| Part | Upstream software | What TechDetechtives supplies |
| --- | --- | --- |
| Ticketing (`ticketing/`) | DFIR-IRIS (LGPL-3.0), installed unmodified at the version in `upstream.lock` | Configuration only: generated database passwords and application secrets, an administrator password and API key, host name, port 8443, and a TLS certificate generated on the host in place of the shipped development certificate. The alert forwarder is original work. |
| Vulnerability scanning (`vulnerability/`) | Greenbone Community Edition (AGPL-3.0, GPL-2.0), installed unmodified from its official container setup at the version in `upstream.lock` | A generated override that publishes only its HTTPS interface, on port 9443, and sets its host name; the default `admin` / `admin` sign-in replaced with a generated password. The connector, dashboard and reports pages are original work. The connector downloads CISA's KEV catalogue and EPSS scores daily, or reads them from `vulnerability/exploitation/`, to rank findings; neither list is copied into this repository. |
| Honeypot (`honeypot/`) | OpenCanary (BSD 3-Clause), installed unmodified into a container image at the commit in `upstream.lock` | Its settings file (which decoys are on, their banners, where it logs), its own Docker network and a reduced privilege list. The shipper is original work. |
| Network inventory (`network/`) | None | Original work. Reads Zeek's records with the read-only key; optionally sends its alerts with its own append-only key. Downloads published advisories (JPCERT/CC, JVN, JVN iPedia, CISA ICS advisories, CISA KEV) or reads them from `network/advisories/`. |
| Rule factory (`rulefactory/`) | None | Original work. Drafts rules on GitHub from public information (a drafted Suricata rule is made from the exploit request in a Nuclei template, ProjectDiscovery, MIT licence, credited in the rule) and opens a pull request; nothing reaches the platform until a person merges it and the overlay is applied again. Its exposure check on the analytics machine reads scan findings with the read-only key and raises DFIR-IRIS alerts with the forwarder's key. |
| Detection rules and rule tests (`platform/detections/`, `platform/tests/`) | None | Original work. Rule tests can live as data next to the rules in `platform/detections/cases/`; CI replays them through Suricata (`.github/workflows/detections.yml`, container image `jasonish/suricata:7.0.11`). |
| Analyst skills (`skills/`) | Community cybersecurity skills library (Apache-2.0), commit in `upstream.lock` | `skills/community/` holds `SKILL.md`, `LICENSE`, `references/` and `assets/` of the 26 skills in `skills/selection.txt`, copied **unchanged** (checksums in `skills/MANIFEST.sha256`); upstream `scripts/` folders and translations are left out. The four skills under `skills/techdetechtives/` are original. |

Test fixtures copied unchanged from other sources: `rulefactory/tests/fixtures/CVE-2021-44228.yaml` and `CVE-2022-26134.yaml` (Nuclei templates, MIT), and the CISA CSAF advisories under `network/tests/advisories/` with a copy of CISA's feed trimmed to those entries (US government works). See `NOTICE.md`.
