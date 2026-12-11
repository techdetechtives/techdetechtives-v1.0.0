# Detection validation

Each TechDetechtives detection rule is paired with a small test that should make it fire. Running the test on a lab endpoint and seeing the alert arrive (and the ticket after it) is how you know the rule, the data collection and the ticketing all work.

The pairing is kept next to the rules in [`platform/detections/validation.yml`](../platform/detections/validation.yml). `scripts/verify.sh repo` fails if a Sigma rule has no entry.

## Where the tests come from

Most tests are from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (Red Canary, MIT licence), a public library of small, self-contained tests mapped to MITRE ATT&CK techniques. TechDetechtives does not copy the tests: the file names each test by its permanent id at a pinned commit, and you install the runner and the test definitions on the lab endpoint yourself. Only Atomic Red Team's index (technique, test name, id and executor) is kept in the repository, in `platform/detections/attack/atomics.json`, so the pairings can be checked and the gaps listed (see [NOTICE.md](../NOTICE.md)). Where no stock test fits a rule, the file gives a single harmless command instead.

## Examples

`validation.yml` holds every pairing: `checks` has one entry for each of the 43 Sigma rules, and `network_checks` (2), `web_network_checks` (3), `ot_network_checks` (11) and `flood_network_checks` (6) hold the Suricata tests. Rules drafted by the rule factory carry their pairing in their case file under `platform/detections/cases/`. The table shows a few of them; read the file for the rest.

| Rule | Technique | Test | Expected |
| --- | --- | --- | --- |
| WMI Provider Host Spawning a Script Interpreter | T1047 | Atomic "WMI Execute Local Process", with the program set to `cscript.exe` | Alert |
| | | Atomic "Create a Process using WMI Query and an Encoded Command" (starts Notepad) | No alert: the rule only watches interpreters |
| PowerShell Encoded Command With Hidden Window | T1059.001 | One command: encoded `Write-Output` in a hidden window | Alert |
| | | Atomic "PowerShell Command Execution" (`powershell.exe -e ...`, visible window) | No alert: a known limit, see the file |
| PowerShell Script Decodes Base64 and Invokes the Result | T1059.001 | Atomic "PowerShell Fileless Script Execution" | Alert (needs Script Block Logging) |
| Download Piped Directly Into a Shell | T1059.004 | Atomic "Detecting pipe-to-shell" and "Command-Line Interface" | Alert (endpoint needs internet access) |
| Suricata 1900001, dynamic DNS query | | `nslookup td-test.duckdns.org` | Alert |
| Suricata 1900002, PowerShell user agent | | `Invoke-WebRequest http://example.com` over plain http | Alert |
| Web rules 1900401 to 1900404 (PHP-CGI injection, web shell commands, PHP code in a request body) | | `curl` requests against a lab web server, under `web_network_checks` | Alert |
| Industrial (OT) rules | | Commands against simulators, under `ot_network_checks` in the file | Alert |
| Flood rules | | `hping3` and `ping` aimed at a lab machine for a few seconds, under `flood_network_checks` | Alert; an ordinary `ping` must stay quiet |
| Layer 2 rules | T1557.002 and others | `arpspoof`, `macof`, `arp-scan` and a changed card address on an isolated lab segment | Alert, after `layer2 on` |
| YARA `TechDetechtives_Script_Base64_Decode_And_Invoke` | | No stock test: needs a file carried over unencrypted traffic past the sensor | |

Validate detections in a lab before production use. The expectations in `validation.yml` come from the rules and the test definitions; each entry has a `confirmed` field in which you record your own result.

## What you need

- A **lab endpoint you own** (a Windows VM for the Windows rules; a Linux VM for the download piped into a shell, the reverse shell and the Linux web server rule; each entry's `needs` line says which, and a few need more, such as a lab domain controller, Microsoft Office or a web server) that is enrolled in the platform with Elastic Agent, so its process events arrive. Do not use the platform itself or the ticketing machine.
- For the Base64 rule: PowerShell Script Block Logging turned on for that endpoint.
- Optional: [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam/wiki) on the endpoint. Most entries also give a plain command that needs nothing installed.

Endpoint protection may block a test. Leave it on; "blocked" is a result worth recording.

## Running a check

1. On the platform, confirm the rules are on: `sudo platform/apply-overlay.sh rules`.
2. In the console's Hunt screen, confirm the endpoint is sending the data named in the entry's `needs` line.
3. On the lab endpoint, look at what the test does, then run it:

   ```powershell
   Invoke-AtomicTest T1047 -TestGuids b3bdfc91-b33e-4c6d-a5c8-d64bee0276b3 -ShowDetails
   Invoke-AtomicTest T1047 -TestGuids b3bdfc91-b33e-4c6d-a5c8-d64bee0276b3 -InputArgs @{ "process_to_execute" = "cscript.exe" }
   ```

   or the entry's `plain` command, here `wmic process call create cscript.exe`.
4. Wait a few minutes (Sigma rules run on a schedule), then search the console's Alerts screen for the rule title.
5. The alert is medium severity, so a DFIR-IRIS ticket should follow a minute or two later.
6. Clean up: the same `Invoke-AtomicTest` command with `-Cleanup`.
7. Write the date and platform version into the entry's `confirmed` field and commit it, or let `scripts/validation_check.py --update` do it (next section).

Run one test at a time, and only the tests in the file. Running a whole technique or the whole library starts many tests at once, including ones that dump credentials or download tools.

## Atomic Red Team

### What is paired

22 rules have at least one Atomic Red Team test that should make them fire: 20 of the 43 Sigma rules, and Suricata rules 1900001 (dynamic DNS) and 1900311 (fast port scan). Some rules also have tests that should leave them quiet, which record a known limit. Of the other Sigma rules, 3 are marked `atomic: none` in `validation.yml`, with the reason no test fits (Atomic Red Team has tests for their techniques, but none does what the rule looks for), and 20 have no Atomic Red Team test for their technique on their platform at all (the industrial network and plant host rules tagged only with ATT&CK for ICS techniques, and three layer 2 rules); they are validated with the manual tests in the file. `platform/tests/test_validation.py` checks that every test id exists in the index under its technique and platform, and that no Sigma rule with tests available is left unpaired without a reason.

### The validation layer

`docs/attack/techdetechtives-validation.json` is an ATT&CK Navigator layer (Enterprise) generated by `scripts/attack_layers.py`. Each technique that has a TechDetechtives rule or an Atomic Red Team test for Windows or Linux is coloured:

| Colour | Meaning | Techniques |
| --- | --- | --- |
| Green | Rule, and a paired Atomic Red Team test that expects an alert | 22 |
| Yellow | Rule; Atomic Red Team tests exist, none is paired (the `atomic: none` rules, and Suricata and YARA rules whose traffic or files no test produces) | 7 |
| Blue | Rule; no Atomic Red Team test for the technique: validate manually | 7 |
| Red | Atomic Red Team tests exist; no TechDetechtives rule (a gap) | 280 |

The score is the number of Atomic Red Team tests for the technique. [docs/attack/README.md](attack/README.md#validation-with-atomic-red-team) has the same counts and the largest gaps; it is generated, so do not edit it.

### Running the tests in the lab

`lab/validation/run-atomics.ps1` runs the paired tests on a lab endpoint: Windows PowerShell 5.1 or later on Windows, PowerShell 7 (`lab/validation/run-atomics.sh`) on Linux. It reads `lab/validation/plan-windows.json` or `plan-linux.json`, which `scripts/validation_plan.py` writes from `validation.yml`. Details and every option: [lab/validation/README.md](../lab/validation/README.md).

Never run it on a production machine, the platform, the ticketing machine or a domain controller. The runner refuses a domain controller, and it executes nothing unless given both `-Execute` and `-AllowHost` with a pattern that matches the machine's name.

1. Dry run first. It lists each test, the command it would run, and the alerts expected, and executes nothing:

   ```powershell
   .\lab\validation\run-atomics.ps1
   ```

2. Run the tests:

   ```powershell
   .\lab\validation\run-atomics.ps1 -Execute -AllowHost 'WIN-VICTIM' -Value 'subnet=10.10.20'
   ```

   For each test the runner gets its prerequisites, runs it, cleans up and waits 20 seconds (`-PauseSeconds`); two tests paired with the same rule are kept six minutes apart, so their alerts cannot be confused. Values in `<angle brackets>` in a test's arguments (a lab address, a subnet) are given with `-Value` or asked for. Tests marked destructive (deleting shadow copies, clearing event logs) run only with `-IncludeDestructive`; take a snapshot first. The test that needs a domain controller is skipped: run it by hand on a lab domain controller, as its entry describes.

3. The runner writes `results-<host>-<utc>.json`: the host's name and addresses and, per test, its start and end time in UTC, exit code or error, and the rules to check.

### Checking the results

On the analytics machine, at least five minutes after the last test:

```bash
python3 scripts/validation_check.py results-win-victim-<utc>.json
```

It reads the platform's alerts with the read-only key (settings from `config/techdetechtives.env`, as the forwarder) and prints PASS, FAIL, WAIT or NOT RUN per test and rule. An alert counts when its rule name is the paired rule's title, it falls between one minute before the test started and five minutes after it ended, and it names the test machine: `host.name` for endpoint rules, one of the machine's addresses for network rules. For a test with `expect: none`, no such alert is a pass. WAIT means the window has not closed yet. The exit status is 0 when every test passed, 1 when one failed.

```bash
python3 scripts/validation_check.py results-win-victim-<utc>.json --update
```

writes the result into `validation.yml`: for a pass, `confirmed:` gets the date and platform version; for a failure, `confirmed: "no"` and `last_failure:` with the date and what was seen. Review the change and commit it.

### When Atomic Red Team moves

The index and the plans are pinned to one Atomic Red Team commit (`upstream.lock`, `atomic_red_team.commit` in `validation.yml`, `art_commit` in the plans). To move to a newer commit:

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/redcanaryco/atomic-red-team /tmp/art
git -C /tmp/art sparse-checkout set --no-cone /atomics/Indexes/Indexes-CSV/ /LICENSE.txt
python3 scripts/atomic_index.py /tmp/art        # atomics.json, and the commit in validation.yml and upstream.lock
python3 -m unittest discover -s platform/tests  # pairings whose test moved or disappeared fail here
python3 scripts/validation_plan.py              # lab/validation/plan-*.json
python3 scripts/attack_layers.py                # validation layer and docs/attack/README.md
```

Fix any pairing the tests report, then run `scripts/verify.sh repo`.

## Network, flood and layer 2 tests

These tests disturb a network on purpose: a flood slows it, ARP poisoning intercepts a machine's traffic, and a flood of made-up card addresses can make a switch misbehave. Run them **only on an isolated lab segment that you own** and that the sensor's mirror covers, for a few seconds or a minute at most, and never against a controller that runs a process or a network other people depend on.

1. Flood rules need nothing but the platform. Layer 2 rules need `sudo platform/apply-overlay.sh layer2 on` first, then ten minutes for Zeek to learn which network cards exist.
2. Run one command from the file's `flood_network_checks` or layer 2 entries from a lab machine.
3. Flood alerts arrive within a minute on the Alerts screen, with the rule name starting `TECHDETECHTIVES Flood`. Layer 2 alerts take a few minutes longer, because the Zeek notice is picked up by a Sigma rule that runs on a schedule; the notice itself is in Hunt at once: `event.dataset:zeek.notice AND notice.note:TechDetechtives*`.
4. If a flood figure is crossed by something ordinary on your network (a backup, a scanner), that is a finding too: note it in the entry and tune the rule (see [DETECTION-COVERAGE.md](DETECTION-COVERAGE.md#floods-and-denial-of-service)).

## If the alert does not arrive

Look for the event first (Hunt, same time window). No event means the endpoint is not sending that data. An event without an alert means the rule is off, has not synced yet, or does not match the fields as the platform stores them; fix the rule in `platform/detections/`, run `sudo scripts/install.sh platform`, and repeat the same test.

## Adding a rule

Add its entry to `validation.yml` in the same change. `platform/detections/attack/atomics.json` lists the Atomic Red Team tests for each technique, and `scripts/fetch-upstream.sh atomic-red-team` downloads the test definitions at the pinned commit so you can read what a test does. Pair a test that should make the rule fire, or mark the rule `atomic: none` with `atomic_reason`; then run `python3 scripts/validation_plan.py` and `python3 scripts/attack_layers.py`.
