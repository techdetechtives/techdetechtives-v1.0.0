# Threat intelligence and community rules: the open-source landscape and how TechDetechtives uses it

What is available in open source for detection rules, threat feeds, reputation and exploit prevention (as checked in December 2026), what is usable without internet access, what it costs in licence terms, and where each piece fits on this platform. The working part is [intel/README.md](../intel/README.md) (`td-intel`).

## The design in one paragraph

Everything that comes from outside is listed in one catalogue (`intel/sources.yml`) with its licence. A machine with internet access mirrors it; a bundle with checksums carries the mirror to machines without. From the mirror alone, `td-intel build` makes the platform's Zeek intel file (detection), firewall and DNS block lists (prevention) and a local lookup database (triage). Online services are optional extras for an analyst's lookup, asked only on request and never with internal addresses. Rules still go through the existing path: rule sets the platform loads itself, TechDetechtives rules in `platform/detections/` with tests, and the rule factory for newly exploited CVEs.

```
 rule sets (Sigma, YARA, Suricata, Nuclei)    IOC feeds (IPs, domains, URLs, hashes)     vulnerability priority (KEV, EPSS)
              │                                          │                                         │
              ▼                                          ▼                                         ▼
   platform's own import + rule factory        td-intel: mirror ─► build                rule factory, td-intel lookup,
   + local mirror for offline search                │          │        │               network inventory advisories
                                                    ▼          ▼        ▼
                                           Zeek intel (alert)  firewall/DNS (block)  lookup (triage, optional online)
```

## Rule sets

"Runs here" means the platform can execute the rules as they are. "Reference" means the logic is useful but has to be rewritten as Sigma, Suricata or YARA first.

| Source | Language | Licence | Runs here | Offline mirror | Notes |
| --- | --- | --- | --- | --- | --- |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | Sigma | Detection Rule License 1.1 | Yes (the platform imports it) | Yes, on | The core community set; the platform enables part of it |
| [CISA Detection_Rules](https://github.com/cisagov/Detection_Rules) | Sigma | US government work, "as is", no licence file | After review | Yes, on | Small (about a dozen rules in December 2026) and current: rules for 2026 CVEs and the BOD 26-04 triage set. Several files have no `.yml` extension; review each before adding it to `platform/detections/sigma/` |
| [YARA Forge](https://yarahq.github.io) | YARA | Per rule (kept in each rule's meta) | Yes (Strelka) | Yes, core package on | Curated from about 70 repositories, compiled and tuned. Core for alerting, extended for hunting |
| [signature-base](https://github.com/Neo23x0/signature-base) | YARA, IOC lists | DRL 1.1 | Yes | Yes, on | Already inside YARA Forge; mirrored for its IOC files |
| [ET Open](https://rules.emergingthreats.net) | Suricata | Mostly BSD, some GPL-2.0 | Yes (default set) | Yes, on | Includes SCADA rules; the platform loads it |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | Nuclei YAML | MIT | Scanner, not sensor | Yes, on | Exploit checks for known CVEs; the rule factory drafts Suricata rules from them |
| [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) | JSON, Sigma, YARA, WDAC | Apache-2.0 | Hashes yes (td-intel); WDAC on endpoints | Yes | Vulnerable driver hashes are on by default as indicators |
| [Elastic detection-rules](https://github.com/elastic/detection-rules) ([explorer](https://elastic.github.io/detection-rules-explorer/)) | KQL, EQL, ES\|QL | Elastic License 2.0 | Reference | Yes, off | Same licence as the platform's Elastic parts. Strong endpoint logic; the explorer is the easiest way to browse it |
| [Splunk security_content](https://github.com/splunk/security_content) | SPL (YAML) | Apache-2.0 | Reference | Yes, off | Large, with attack data for testing |
| [Chronicle detection-rules](https://github.com/chronicle/detection-rules) | YARA-L 2.0 | Apache-2.0 | Reference (needs Google SecOps) | Yes, off | |
| [Panther analysis](https://github.com/panther-labs/panther-analysis) | Python | Apache-2.0 | Reference | Yes, off | Strong on cloud and SaaS logs |
| [Anvilogic Armory](https://github.com/anvilogic-forge/armory) | Sigma-like | GPL-3.0 | Reference | Yes, off | Copying rules into this repository's MIT sets would mix licences: rewrite, do not copy |
| [Falco rules](https://github.com/falcosecurity/rules) | Falco | Apache-2.0 | Only with Falco on hosts | Yes, off | Linux and container runtime detection |
| [delivr.to detections](https://github.com/delivr-to/detections) | Sigma, YARA | No licence file | Reference only | Yes, off | Phishing payload delivery; without a licence, read but do not copy |
| [Exabeam Content-Doc](https://github.com/ExabeamLabs/Content-Doc) | Documentation | Apache-2.0 | No | Not listed | Documentation of Exabeam's content, not rules |
| Datadog, Sekoia built-in rules | Proprietary | Vendor terms | No | No | Documentation pages only; vendor-locked |

**Engines.** YARA-X reached 1.0 in June 2025 and is where new YARA features go; YARA 4.x is bug-fix only. About 99% of rules run unchanged. Strelka on the platform uses classic YARA today, so rules written here are checked with `yara`; prefer YARA-X for scanning mirrored files on the analytics machine.

## Indicator feeds and reputation

| Feed | What | Licence or terms | Key | td-intel default |
| --- | --- | --- | --- | --- |
| Spamhaus DROP (v4, v6; EDROP merged in April 2024) | Criminal and hijacked networks | Free for any use; credit Spamhaus, keep the date; fetch at most hourly | No | On, alert |
| abuse.ch Feodo Tracker | Botnet command servers | CC0 | No | On, alert |
| abuse.ch ThreatFox, URLhaus, MalwareBazaar | C2, payload URLs, malware hashes | Free for non-profit use; commercial needs a Spamhaus subscription; no AI training; Auth-Key required since 30 June 2025 | Free Auth-Key | On when the key is set, alert |
| ET compromised hosts | Compromised attacking hosts | ET Open terms | No | On, alert |
| CINS Army, blocklist.de, IPsum | Scanners, brute forcers, multi-list consensus | Free; IPsum is Unlicense | No | On, record only |
| FireHOL level 1 | Firewall aggregate (includes bogons) | Per included list | No | Off (firewall only) |
| Tor exit list | Tor exits | Public | No | Off (policy decision) |
| LevelBlue (AlienVault) OTX | Community pulses | Free account | Yes | On when the key is set, record only |
| MISP (your instance) | Your and your sharing groups' indicators | AGPL software; TLP per event | Yes | On when configured, alert |
| OpenCTI Community (your instance) | Knowledge base; CSV feeds of indicators | Apache-2.0 (Enterprise features separate) | Token | On when configured, alert |
| CISA KEV | Exploited CVEs | Public | No | On (lookup, rule factory) |
| FIRST EPSS | Exploitation probability per CVE | Free, cite FIRST | No | On (lookup) |

Commercial and paid tiers (Spamhaus DQS and BGP feeds, VirusTotal premium, GreyNoise paid, Recorded Future and so on) slot in the same way: a catalogue entry with a key setting.

**MISP or OpenCTI?** For one site, start with neither: td-intel's catalogue and your own list cover it. Add MISP when you need to share indicators with partners or a sector ISAC (it is the exchange format most of them speak). Add OpenCTI when you need a knowledge base that links actors, campaigns, techniques and indicators. Both feed td-intel the same way.

## "Zero-day" and exploit prevention: what open source can and cannot do

A true zero-day has no signature by definition. What works is a set of layers that each shrink the window:

1. **Know what is being exploited now.** CISA KEV plus EPSS rank what to patch first; `td-intel lookup CVE-...` gives both offline, and the network inventory matches published advisories to your devices.
2. **Have a rule within hours of disclosure.** The rule factory turns new KEV remote-code-execution entries into tested Suricata, Sigma and YARA drafts. CISA's Detection_Rules and SigmaHQ's emerging-threats folder often publish first; the mirror makes them searchable offline.
3. **Detect behaviour, not the exploit.** The standing Sigma rules (web server or product process starting a shell, LSASS access, recovery inhibition) catch what follows an unknown exploit. This is the only layer that works on day zero.
4. **Block known infrastructure.** Firewall and DNS lists from td-intel stop the second stage (payload download, command server) even when the first stage was new.
5. **Reduce what can be exploited.** Driver block lists (LOLDrivers, Microsoft's recommended block rules) through WDAC; attack surface reduction rules; a web application firewall such as ModSecurity or Coraza with the OWASP Core Rule Set in front of internet-facing web applications; CrowdSec where community-shared blocking of attacking addresses fits (its engine is MIT, its community block list needs an account and sharing your signals).

The sensor itself watches a copy of the traffic and cannot block; prevention happens at the firewall, DNS resolver, web application firewall and endpoint.

## Licence rules for this repository

* Nothing from a feed or a rule set is committed here. The mirror lives outside the checkout (`TD_INTEL_HOME`).
* Rules written for `platform/detections/` are MIT. Adapting the idea of a community rule is fine; copying its text brings its licence with it (DRL 1.1 needs attribution, GPL-3.0 would change the licence of the set). The rule factory's practice applies: search and report, never copy.
* Sources with non-commercial terms (abuse.ch's keyed platforms, VirusTotal's public API) are fine for a non-profit or internal research deployment. A commercial deployment needs the paid tier.

## What comes next

* Have the rule factory search the local mirror instead of the internet, so it also works on an isolated machine.
* A curated "TechDetechtives picks" step that copies reviewed community Sigma rules (CISA, SigmaHQ emerging threats) into the platform's local repository with their attribution, after the same tests the hand-written rules pass.
* Suricata datasets for very large indicator sets, if Zeek memory becomes the limit.
* A MISP export of the platform's own confirmed indicators, closing the loop from a DFIR-IRIS case back to the shared intelligence.
