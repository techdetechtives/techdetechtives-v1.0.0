# Threat intelligence (td-intel)

Block lists, threat feeds and community rule sets, kept in a local mirror so that everything works on a network without internet access. Online services are an option you switch on, never a requirement.

```
                 internet side                                    │        isolated side (optional)
                                                                  │
 sources.yml ──► td-intel sync ──► mirror/  ──► td-intel bundle ──┼──► td-intel import ──► mirror/
 (what, where,    (each source at   data, meta.json,  one .tar.gz │    (every file checked
  licence)         its own pace)    rules/            + .sha256   │     before unpacking)
                                       │                          │                          │
                                       └──────────── td-intel build (no internet) ◄──────────┘
                                                          │
            ┌───────────────────────┬────────────────────┼────────────────────┬──────────────────────┐
            ▼                       ▼                    ▼                    ▼                      ▼
   zeek/intel.dat          firewall/ipv4.txt       dns/rpz.zone        intel.sqlite           indicators.csv
   td-intel install ──►    ipv6.txt                (DNS firewall)      td-intel lookup        (analysts)
   platform: intel log,    td-blocklist.nft                            [--online: AbuseIPDB,
   alert on a match        (block at the edge)                          GreyNoise, VirusTotal, ...]
```

The platform sensor watches a copy of the traffic, so it detects and cannot block. Blocking is the job of the firewall and DNS lists `build` writes; detection is the job of the intel file, which Zeek checks against every connection, DNS query, HTTP host and URL, TLS certificate and file hash it sees. A match on a list marked for alerting becomes an alert (Sigma rule *Threat Intelligence Match*) and, at high severity, a DFIR-IRIS ticket. Every other match is in the intel log for hunting.

## Quick start

On a machine with internet access (the analytics machine is a good place):

```bash
cd intel
python3 -m td_intel sources            # what is listed, what is on, what needs a key
python3 -m td_intel sync               # download what is due (each source at its own pace)
python3 -m td_intel build              # make the lists and the lookup database
python3 -m td_intel lookup 1.2.3.4 evil.example.com CVE-2024-3400
```

On the Security Onion manager, with the same checkout and the built files (copy `$TD_INTEL_HOME/out/` across, or bundle and build there):

```bash
sudo TD_INTEL_HOME=/opt/td-intel python3 -m td_intel install --dry-run
sudo TD_INTEL_HOME=/opt/td-intel python3 -m td_intel install          # the platform applies it within minutes
sudo TD_INTEL_HOME=/opt/td-intel python3 -m td_intel install --revert # take it out again
```

To keep it current, run `sync` and `build` hourly (each source still waits its own `every_hours`), for example with a systemd timer or cron:

```
15 * * * *  cd /opt/techdetechtives/intel && python3 -m td_intel sync && python3 -m td_intel build
```

Needs Python 3.9 or later and PyYAML (already used by the rest of the repository), and `git` for rule sets.

## Without internet access

```bash
# on the internet side
python3 -m td_intel sync && python3 -m td_intel bundle          # writes bundles/td-intel-<time>.tar.gz and .sha256
# carry both files across (removable media, data diode, one-way transfer)
# on the isolated side
export TD_INTEL_OFFLINE=1                                        # sync and online lookups refuse to run here
python3 -m td_intel import td-intel-20261210T2200Z.tar.gz        # checks the .sha256 and every file's sum first
python3 -m td_intel build && sudo python3 -m td_intel install
```

A bundle carries the mirror without git history. If the `.sha256` file or any sum in the bundle's manifest does not match, nothing is unpacked. The `.sha256` file only proves the bundle was not damaged on the way; where the transfer itself is not trusted, sign the bundle with your own tooling (for example `gpg --detach-sign`) and check the signature before importing.

## What goes where

| Source setting `use` | Output | Who uses it |
| --- | --- | --- |
| `zeek` | `out/zeek/intel.dat` | `td-intel install` puts it in the platform's Zeek intel file |
| `firewall` | `out/firewall/ipv4.txt`, `ipv6.txt` (merged networks), `td-blocklist.nft` | Firewall URL tables (pfSense, OPNsense, MikroTik, FortiGate external block lists), `nft -f`, ipset |
| `dns` | `out/dns/rpz.zone` | BIND, Unbound, PowerDNS or Knot as a response policy zone (answers NXDOMAIN) |
| `lookup` | `intel.sqlite` | `td-intel lookup` |

`notice: true` sources raise an alert on a match; `notice: false` sources are recorded for hunting only. High-confidence, low-noise lists alert by default (Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar, Spamhaus DROP, LOLDrivers, MISP, OpenCTI, your own list); reputation lists of scanners and brute forcers (CINS, blocklist.de, IPsum, OTX) only record.

## Guards

Every value is parsed and checked before it goes anywhere: anything that is not a valid address, network, domain, URL or hash is dropped. Private, loopback, link-local, multicast, documentation and other reserved ranges are always dropped, as are networks wider than /8 (IPv4) or /16 (IPv6), so a bad feed line cannot block or alert on your own network. Your allowlist (`intel/allowlist.txt`, plus any files in `TD_INTEL_ALLOWLIST`, colon-separated) wins over every feed; a domain there covers its subdomains. A mirrored copy older than its source's `max_age_days` is not used at all: stale lists are how block lists end up blocking a cloud address that changed hands. A download that comes back empty, as a web page, or as an API error never replaces the last good copy. The Zeek file is capped at `TD_INTEL_ZEEK_MAX` indicators (default 300,000), highest confidence first.

`build` writes `out/report.json`: how many values each source gave, how many were dropped and why.

## Online lookups

`td-intel lookup VALUE --online` also asks the outside services you have configured. That sends the value to them, so it happens only when you ask for it, never for private or reserved addresses, and never with `TD_INTEL_OFFLINE=1`.

| Service | Setting | Free tier | Answers |
| --- | --- | --- | --- |
| Shodan InternetDB | none | Free, no key | Open ports, known CVEs, tags |
| GreyNoise Community | `TD_INTEL_GREYNOISE_KEY` (optional) | Free, rate-limited | Internet scanner or known-good service (RIOT) |
| AbuseIPDB | `TD_INTEL_ABUSEIPDB_KEY` | 1,000 checks a day | Abuse confidence score, reports |
| VirusTotal | `TD_INTEL_VT_KEY` | 500 a day, non-commercial | Engine verdicts for addresses, domains, URLs, hashes |
| LevelBlue (AlienVault) OTX | `TD_INTEL_OTX_KEY` | Free | Pulses that mention the value |
| ThreatFox | `TD_INTEL_ABUSECH_KEY` | Free, non-profit use | Malware family |
| MISP | `TD_INTEL_MISP_URL`, `TD_INTEL_MISP_KEY` | Your instance | Matching attributes and events |
| FIRST EPSS | none | Free | Today's exploitation probability for a CVE |

Free-tier limits are as published in December 2026 and change; check each service before relying on them. `TD_INTEL_ONLINE` (comma-separated) limits which are asked; `--service NAME` picks one.

## Sources

`sources.yml` lists every source with its licence. In short:

* **On by default, no key:** Spamhaus DROP (IPv4, IPv6), Feodo Tracker, ET compromised hosts, CINS Army, blocklist.de, IPsum (level 3), LOLDrivers, CISA KEV, EPSS; rule sets SigmaHQ, YARA Forge core, CISA Detection_Rules, signature-base, ET Open, nuclei-templates.
* **On once you set a key:** ThreatFox, URLhaus and MalwareBazaar (one free abuse.ch Auth-Key; free for non-profit use, commercial use needs a Spamhaus subscription), OTX, your MISP, your OpenCTI CSV feed.
* **Off by default:** FireHOL level 1 (firewall-only aggregate), Tor exit relays, and reference rule sets in other query languages: Splunk security_content, Elastic detection-rules, Chronicle (YARA-L), Panther, Anvilogic, Falco, delivr.to, LOLDrivers repository. Turn one on with `enabled: true`, or sync it once by name: `td-intel sync splunk-security-content`.

Your own indicators go in `intel/local-indicators.txt`, or in the file named by `TD_INTEL_LOCAL`. Add a source by adding an entry to `sources.yml`; `lines`, `csv` and `auto` cover most plain lists.

Nothing from these sources is copied into this repository. Respect each source's terms: several ask for credit, a fetch interval, or a subscription for commercial use, and abuse.ch data may not be used to train AI models.

## Settings

| Setting | Use |
| --- | --- |
| `TD_INTEL_HOME` | Mirror, database and outputs (default `~/.local/share/td-intel`) |
| `TD_INTEL_OFFLINE` | `1` on a machine that must never reach the internet: sync and online lookups refuse |
| `TD_INTEL_LOCAL` | Your own indicator list (default `intel/local-indicators.txt`) |
| `TD_INTEL_ALLOWLIST` | Extra allowlist files, colon-separated |
| `TD_INTEL_ZEEK_MAX` | Most indicators in the Zeek file (default 300000) |
| `TD_INTEL_MAX_BYTES` | Largest download accepted (default 512 MiB) |
| `TD_INTEL_ABUSECH_KEY`, `TD_INTEL_OTX_KEY`, `TD_INTEL_MISP_URL`, `TD_INTEL_MISP_KEY`, `TD_INTEL_OPENCTI_FEED_URL`, `TD_INTEL_OPENCTI_TOKEN` | Keyed sources |
| `TD_INTEL_ABUSEIPDB_KEY`, `TD_INTEL_GREYNOISE_KEY`, `TD_INTEL_VT_KEY`, `TD_INTEL_ONLINE` | Online lookups |
| `TD_SO_LOCAL`, `TD_SO_DEFAULT`, `TD_BACKUP_ROOT` | Platform paths for `install` (defaults are Security Onion's) |
| `HTTPS_PROXY` | Honoured for every download |

Keep keys in `config/techdetechtives.env` (not committed) or the service manager's environment, never in `sources.yml`. Keys never appear in `meta.json`, logs or bundles.

## Tests

```bash
python3 -m unittest discover -s intel/tests -v
```

Offline, from hand-written fixtures: parsing every format, the guards, stale copies, the error-page check, the bundle round trip and tamper check, unsafe archive paths, the lookup database, and `install` keeping an analyst's own lines and the file's own columns.

## Limits

* Zeek matches what it can see: plain DNS, HTTP, TLS certificate names and server names, connection addresses and file hashes. Encrypted DNS (DoH, DoT) and HTTPS paths are invisible to it, so URL indicators match only plain HTTP.
* IP reputation ages fast. A cloud or hosting address on a list today may be a harmless tenant next week; that is why scanner lists only record, and why stale copies are refused.
* `install` writes the platform's one intel file. Security Onion copies it to every sensor; a very large file costs sensor memory, which is what `TD_INTEL_ZEEK_MAX` is for.
* Rule sets are mirrored for offline reading, searching and file scanning (`yara -r`). The platform fetches its own Suricata, Sigma and YARA sets; on an air-gapped Security Onion, follow its own air-gap update procedure for those.
