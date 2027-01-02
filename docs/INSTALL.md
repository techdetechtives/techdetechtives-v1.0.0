# Installation

This guide installs the complete TechDetechtives product, in order: the platform overlay on a Security Onion manager, then the analytics machine (workbench, ticketing, vulnerability scanning, network inventory), then the honeypot. Every command below is run from the root of a clone of this repository on the machine named in the step.

Building a test lab on VMware ESXi instead? [lab/README.md](../lab/README.md) walks through the same steps with a full virtual network, OT simulators and a validation runbook.

## 1. Machine roles and sizing

| Machine | Runs | Starting size |
| --- | --- | --- |
| **Platform** | Security Onion 3.x manager (standalone, or the manager of a distributed grid): collection, Suricata, Zeek, Strelka, Elasticsearch, the console. The TechDetechtives overlay is applied here. | Security Onion's own hardware requirements for the chosen installation type. A small standalone deployment starts at about 8 CPU cores, 24 to 32 GB RAM (reserved, not ballooned, on a hypervisor) and 400 GB disk, with a second network card for the monitored traffic. |
| **Analytics machine** | Hunting workbench (Jupyter and Spark), DFIR-IRIS ticketing with the alert forwarder, Greenbone vulnerability scanning with the vulnerability dashboard, network inventory and traffic map, rule factory exposure check. Component guides also call it the ticketing machine. | Any current Linux with Docker. Workbench alone: 4 cores, 8 GB RAM. With ticketing, vulnerability scanning and the inventory: 6 or more cores, 16 GB RAM or more, 250 GB disk (Greenbone alone recommends 4 cores, 8 GB and 60 GB). |
| **Honeypot machine** | OpenCanary decoys and the shipper. Used for nothing else, never the platform. | 1 core, 2 GB RAM, 20 GB disk, on the network to be watched. |

The analytics parts can be split across machines if needed; each part's guide says what it needs from the others.

### Network access

| From | To | Port | Purpose |
| --- | --- | --- | --- |
| Analytics machine | Platform | TCP 9200 | Read events (read-only key); send findings and inventory changes (append-only keys) |
| Honeypot machine | Platform | TCP 9200 | Send decoy contacts (append-only key) |
| Endpoints | Platform | TCP 443, 5055, 8220 | Elastic Agent enrolment and data |
| Analysts | Platform | TCP 443 | Console |
| Analysts | Analytics machine | TCP 8443, 8444, 8445, 9443, 22 | DFIR-IRIS, vulnerability dashboard, network inventory, Greenbone, SSH tunnel to Jupyter |
| Analytics and honeypot machines | Internet | HTTPS | Once, at install: container images, DFIR-IRIS, Greenbone and OpenCanary sources. Afterwards: Greenbone's feed updates, published advisories and exploitation data (optional) |

Port 9200 on the platform is opened per machine by the key scripts (`--allow-ip`). Keep everything else on the internal network; nothing in TechDetechtives needs to be reachable from the internet.

## 2. Prerequisites

**Platform.** A working Security Onion 3.x installation, set up from Security Onion's official ISO or installer (verify the image as its download page describes). TechDetechtives does not install Security Onion. Before continuing:

- `sudo so-status` shows every container running, including `so-zeek` and `so-suricata`. See [Troubleshooting](#zeek-is-missing-in-so-status) if Zeek is missing.
- HOME_NET is set to your own address ranges (Administration, Configuration, suricata, config, vars, address-groups).
- `git` is installed (`sudo dnf -y install git`).

**Analytics and honeypot machines.** Docker with the Compose plugin, `git`, `openssl`, `python3` and `curl`. On Ubuntu or Debian:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 git openssl python3 curl
sudo usermod -aG docker "$USER" && newgrp docker
docker compose version          # must print a version
```

Each machine needs the platform's host name to resolve. If DNS does not provide it, add it to `/etc/hosts` (the installers stop and show the line when it is missing):

```bash
echo '<platform IP>  <platform host name>' | sudo tee -a /etc/hosts
```

Get the repository on each machine:

```bash
git clone https://github.com/techdetechtives/techdetechtives-v1.0.0.git techdetechtives && cd techdetechtives
```

## 3. Keys: rules for handling them

The installation creates Elasticsearch API keys on the platform. Each is printed **once**, by the script that creates it.

| Key | Created with | Goes into `config/techdetechtives.env` as | Can do |
| --- | --- | --- | --- |
| Read-only | `sudo platform/create-readonly-key.sh` | `TD_ES_API_KEY` (with `TD_ES_HOST`) on the analytics machine | Read `logs-*` and `so-*`; nothing else |
| Vulnerability ingest | `sudo platform/create-ingest-key.sh` | `TD_ES_INGEST_API_KEY` on the analytics machine | Append scan findings only |
| Network ingest | `sudo platform/create-ingest-key.sh --for network` | `TD_NET_INGEST_API_KEY` on the analytics machine | Append inventory changes only |
| Honeypot ingest | `sudo platform/create-ingest-key.sh --for honeypot` | `TD_HONEYPOT_API_KEY` on the honeypot machine | Append decoy contacts only |

- Copy each printed line straight into `config/techdetechtives.env` on the machine that uses it. **Never paste keys into chats, tickets, notebooks or e-mail.**
- `config/techdetechtives.env` is git-ignored and created with mode 600. Do not print it or copy it between machines; in particular, the honeypot machine holds only its own key.
- The read-only key expires after 90 days by default (`--expiration`), the ingest keys after 365 days. Re-run the script to rotate a key; each script prints the command that deletes its key.
- Each machine also needs the platform's CA certificate, `/etc/pki/ca.crt` on the manager (a public file), saved as `analytics/certs/so-ca.crt` in its clone.

## 4. Installation steps

### Step 1. Platform overlay (on the Security Onion manager)

```bash
sudo scripts/install.sh platform --dry-run        # show what would change
sudo scripts/install.sh platform \
     --jupyter-url http://127.0.0.1:8888 \
     --tickets-url https://<analytics machine name>:8443 \
     --vuln-url https://<analytics machine name>:8444
sudo scripts/verify.sh platform
```

This installs the login banner and console overview page, commits the TechDetechtives Sigma, Suricata and YARA rules to the platform's local rule repositories, and sets the platform to switch local Sigma and YARA rules on when it imports them. Everything it changes is listed in [MODIFICATIONS.md](../MODIFICATIONS.md); previous pages and settings are backed up under `/nsm/backup/techdetechtives/`.

Options of the platform step:

| Option | Effect |
| --- | --- |
| `--dry-run` | Show what would change; change nothing |
| `--no-salt` | Do not apply the console's Salt state now; the console picks up the pages at its next scheduled run |
| `--no-auto-enable` | Leave the platform's rule-enable settings alone |
| `--jupyter-url URL`, `--tickets-url URL`, `--vuln-url URL` | Addresses shown on the overview page. The URLs can be given later by re-running the step |
| `--brand-image-url URL` or `none` | Where the overview page loads the emblem from. The default is this repository on GitHub, which needs internet access from analysts' browsers; use an internal address or `none` on isolated networks |

The platform imports the rules at its next rule sync, or at once from Detections, Options, Full Update. Then check that they are on:

```bash
sudo platform/apply-overlay.sh rules      # each rule, ENABLED or disabled
```

Rules the platform imported before the enable setting was in place stay switched off; enable those once under Detections.

**Optional: layer 2 watch** (ARP poisoning, changed card addresses, MAC flooding). It adds one script to Zeek, which restarts briefly. It needs Zeek running, a sensor that receives the segment's ARP traffic, and one Zeek worker process (Administration, Configuration, zeek, config, node, `lb_procs` at 1). It is supported where Zeek runs on the manager itself, as in a standalone installation.

```bash
sudo platform/apply-overlay.sh layer2 on
sudo platform/apply-overlay.sh layer2 status
```

Details: [DETECTION-COVERAGE.md](DETECTION-COVERAGE.md#layer-2-arp-poisoning-changed-card-addresses-mac-flooding).

### Step 2. Read-only key (on the manager)

```bash
sudo platform/create-readonly-key.sh --allow-ip <analytics machine IP>
```

It prints the `TD_ES_HOST` and `TD_ES_API_KEY` lines and the command to copy the CA certificate. `--allow-ip` adds the analytics machine to the `elasticsearch_rest` firewall host group (port 9200).

### Step 3. Configuration file and certificate (on the analytics machine)

```bash
cp config/techdetechtives.env.example config/techdetechtives.env && chmod 600 config/techdetechtives.env
# add TD_ES_HOST and TD_ES_API_KEY from step 2 to config/techdetechtives.env
```

On the manager, copy the CA certificate across:

```bash
sudo scp /etc/pki/ca.crt <user>@<analytics machine IP>:techdetechtives/analytics/certs/so-ca.crt
```

`TD_ES_HOST` must be the platform's host name, not its address, so that the TLS certificate matches.

### Step 4. Analytics workbench (on the analytics machine)

```bash
scripts/install.sh analytics
scripts/verify.sh analytics
```

Jupyter listens on `127.0.0.1:8888` only. Reach it through an SSH tunnel and sign in with the `TD_JUPYTER_TOKEN` value from the configuration file (generated by the installer):

```bash
ssh -L 8888:127.0.0.1:8888 <user>@<analytics machine>
# then browse to http://127.0.0.1:8888/lab
```

With `TD_ES_HOST` left empty the workbench starts on bundled synthetic sample data, which is a way to try the notebooks without a platform.

### Step 5. Ticketing (on the analytics machine)

```bash
scripts/install.sh ticketing --name <name analysts will use> --ip <this machine's internal IP>
scripts/verify.sh ticketing
```

Installs DFIR-IRIS on this machine with generated passwords and its own TLS certificate (`--port` changes the default 8443), then starts the forwarder that opens one DFIR-IRIS alert for every platform alert at medium severity or above. Sign in at `https://<name>:8443` as `administrator` with the `IRIS_ADM_PASSWORD` value in `ticketing/iris-web/.env`, and change the password. For least privilege, create a DFIR-IRIS user with only the "alerts write" permission, put its API key in `TD_IRIS_API_KEY` and re-run the command. See [ticketing/README.md](../ticketing/README.md).

### Step 6. Vulnerability scanning (on the analytics machine)

On the manager, create the ingest key for findings:

```bash
sudo platform/create-ingest-key.sh
```

Add the printed `TD_ES_INGEST_API_KEY=` line to the configuration file on the analytics machine (not on `TD_ES_API_KEY`, which is the read-only key), then:

```bash
scripts/install.sh vulnerability --name <name analysts will use> --ip <this machine's internal IP>
scripts/verify.sh vulnerability
```

Installs Greenbone Community Edition (interface on 9443, `--port`) and the TechDetechtives vulnerability dashboard and reports pages (8444, `--dash-port`). Greenbone's default `admin` / `admin` sign-in is replaced with a generated password. Greenbone's vulnerability data takes from several minutes to a few hours to load after the first start; the dashboard shows a notice until it has. See [vulnerability/README.md](../vulnerability/README.md) for the first scan.

### Step 7. Network inventory and traffic map (on the analytics machine)

On the manager, create the key through which inventory changes become platform alerts:

```bash
sudo platform/create-ingest-key.sh --for network
```

Add the printed `TD_NET_INGEST_API_KEY=` line to the configuration file, then:

```bash
scripts/install.sh network --name <this machine's name> --ip <this machine's IP> \
   --zones "Control=10.10.1.0/24,Office=172.16.0.0/16" --inside "10.10.0.0/16,172.16.0.0/16" \
   --watch "Honeywell Experion PKS; Honeywell C300"
scripts/verify.sh network
```

All options are optional and remembered: `--port` (default 8445), `--inside`, `--zones`, `--learn-hours` (default 72), `--advisories on|off`, `--watch`, `--advisory-proxy URL`. The pages are at `https://<name>:8445`. The inventory needs Zeek running on the platform. `scripts/install.sh network --accept` makes the present state the new baseline after planned changes; `scripts/install.sh network --fetch-advisories` fetches advisories at once. See [network/README.md](../network/README.md).

### Step 8. Rule factory exposure check (on the analytics machine, optional)

```bash
scripts/install.sh rulefactory
docker logs -f td-rulefactory
```

Uses the forwarder's settings (`TD_ES_HOST`, `TD_ES_API_KEY`, `TD_IRIS_URL`, `TD_IRIS_API_KEY`), so ticketing must be installed first. Every 6 hours it raises a DFIR-IRIS alert for each actively exploited remote-code-execution flaw (CISA KEV) that the scanner finds on your hosts. The drafting half runs on GitHub; see [rulefactory/README.md](../rulefactory/README.md).

### Step 9. Link the console to the analytics machine (on the manager)

If the ticketing and vulnerability addresses were not given in step 1, re-apply the overlay with them:

```bash
sudo scripts/install.sh platform --tickets-url https://<analytics machine name>:8443 --vuln-url https://<analytics machine name>:8444
```

### Step 10. Honeypot (on the honeypot machine)

On the manager:

```bash
sudo platform/create-ingest-key.sh --for honeypot --allow-ip <honeypot machine IP>
sudo scp /etc/pki/ca.crt <user>@<honeypot machine IP>:techdetechtives/analytics/certs/so-ca.crt
```

On the honeypot machine:

```bash
cp config/techdetechtives.env.example config/techdetechtives.env && chmod 600 config/techdetechtives.env
# set TD_ES_HOST and add the TD_HONEYPOT_API_KEY line printed on the manager
# optional: TD_HONEYPOT_IGNORE_IPS=<vulnerability scanner address>
scripts/install.sh honeypot --name <a server-like name> --ip <this machine's IP>
scripts/verify.sh honeypot
```

Options: `--services LIST` (default `ftp,http,telnet,mysql,mssql,rdp,vnc,redis`; `honeypot/setup-honeypot.sh --list` shows all), `--port NAME=PORT` (for example `--port ssh=2222` when the machine's own SSH uses port 22), `--bind ADDRESS`. The installer refuses to run on the platform. Keep the vulnerability scanner out of the honeypot, by leaving it out of scan targets or listing it in `TD_HONEYPOT_IGNORE_IPS`. See [honeypot/README.md](../honeypot/README.md).

### Step 11. Analyst skills (where the AI assistant runs, optional)

```bash
scripts/install.sh skills                         # into ~/.claude/skills
scripts/install.sh skills --target <skills folder> --only-techdetechtives
```

See [skills/README.md](../skills/README.md).

## 5. Verification

| Where | Command | Checks |
| --- | --- | --- |
| Anywhere | `scripts/verify.sh repo` | Licence files, scripts, notebooks, rules and their test pairing, community skills against their manifest, and the automated tests |
| Platform | `sudo scripts/verify.sh platform` | Console pages, rule files and rule settings in place (`apply-overlay.sh status`) |
| Analytics machine | `scripts/verify.sh analytics` | Workbench running; Spark and platform connection self-test |
| Analytics machine | `scripts/verify.sh ticketing` | DFIR-IRIS services; forwarder reaches the platform and DFIR-IRIS |
| Analytics machine | `scripts/verify.sh vulnerability` | Greenbone services; connector reaches Greenbone and its outputs |
| Analytics machine | `scripts/verify.sh network` | Inventory reads the platform, connection records present, advisory sources readable |
| Honeypot machine | `scripts/verify.sh honeypot` | Decoy ports answer; shipper reaches the platform |

To see an alert travel the whole path, touch a decoy from another machine (`curl http://<honeypot address>/index.html`): within about half a minute there is an alert on the platform's Alerts page, and a minute or two later a ticket in DFIR-IRIS.

Validate detections in a lab before production use: [DETECTION-VALIDATION.md](DETECTION-VALIDATION.md) pairs every Sigma rule with a test that should make it fire.

## 6. Upgrading

- **Security Onion:** with its own upgrade tool, `sudo soup`. The overlay lives in the platform's local override folders and local rule repositories, which upgrades keep. Afterwards run `sudo scripts/verify.sh platform`; if the layer 2 watch is on, run `sudo platform/apply-overlay.sh layer2 on` again so that Zeek's load list picks up the new release's default. `scripts/fetch-upstream.sh securityonion` fetches the pinned upstream source for comparison.
- **TechDetechtives:** on each machine, `git pull`, then re-run the install command of each part installed there (`sudo scripts/install.sh platform ...` on the manager; `scripts/install.sh analytics`, `ticketing`, `vulnerability`, `network`, `rulefactory` or `honeypot` elsewhere) with the same options, and its `scripts/verify.sh` check. Settings, keys and data are kept.
- **DFIR-IRIS:** change its line in `upstream.lock` to the new version, read the DFIR-IRIS upgrade notes, back up the Docker volumes, and re-run `scripts/install.sh ticketing`.
- **Greenbone:** re-running `scripts/install.sh vulnerability` fetches its newest images and data. The installer waits up to an hour for the data containers; allow longer with `TD_GB_WAIT_MINUTES=120 scripts/install.sh vulnerability ...`.

## 7. Reverting

On the manager:

```bash
sudo platform/apply-overlay.sh revert --dry-run     # show what would be undone
sudo platform/apply-overlay.sh revert
```

Revert restores the previous console pages, removes the TechDetechtives rule files, takes back out of the rule settings exactly what was added, and switches the layer 2 watch off if it is on (`sudo platform/apply-overlay.sh layer2 off` does only the latter). Detections the console has already imported stay there, switched on, until disabled on its Detections page; revert prints how many and the steps.

Delete the API keys with the command each key script printed:

```bash
sudo so-elasticsearch-query _security/api_key -XDELETE -d '{"name":"techdetechtives-analytics-ro"}'
```

(and likewise `techdetechtives-vulnerability-ingest`, `techdetechtives-network-ingest`, `techdetechtives-honeypot-ingest`). Remove the analytics and honeypot addresses from the `elasticsearch_rest` host group under Administration, Configuration, firewall, hostgroups.

On the other machines, stop each part; data is kept until you remove its Docker volumes yourself:

```bash
scripts/install.sh analytics-down
scripts/install.sh ticketing-down
scripts/install.sh vulnerability-down
scripts/install.sh network-down
scripts/install.sh rulefactory-down
scripts/install.sh honeypot-down        # on the honeypot machine
skills/install-skills.sh --remove       # where the skills were installed
```

## 8. Troubleshooting

### Zeek is missing in `so-status`

`sudo so-status` lists `so-zeek` as missing when its container is not running. Without Zeek, connection records, protocol decoding, the Sigma rules on network data, the layer 2 watch and the network inventory stay empty; Suricata alerts still work.

1. Check that Zeek is enabled: Administration, Configuration, zeek, `enabled` must be true. Security Onion's default for this setting is off; the installation type chosen in setup decides whether it is switched on.
2. Apply the Zeek state and check again:

   ```bash
   sudo salt-call state.apply zeek queue=True
   sudo so-status
   sudo docker logs --tail 50 so-zeek
   ```

3. Check the monitor interface: it must have link, carry no IP address, and receive the mirrored traffic (on VMware, a port group with promiscuous mode).
4. If Zeek stopped after `layer2 on`, run `sudo platform/apply-overlay.sh layer2 off` and check again.

### Salt highstate keeps looping on the platform

Security Onion runs `/usr/sbin/so-salt-minion-check` from cron every five minutes. A scheduled job touches `/opt/so/log/salt/state-apply-test` every few minutes; when that file has not been touched for longer than an hour plus the highstate interval (and the machine has been up for more than 30 minutes), the check kills and restarts the salt-minion and queues a new highstate. If the minion is too slow to apply states, this repeats indefinitely.

```bash
sudo tail -n 50 /opt/so/log/salt/so-salt-minion-check     # restarts and their reasons
ls -l /opt/so/log/salt/state-apply-test                   # when the minion last applied a state
sudo tail -n 100 /opt/so/log/salt/minion                  # what the minion is doing
sudo salt-call --local saltutil.running                   # jobs in progress
```

Common causes are too little memory or CPU for the installation type, a full disk, and a minion that hangs at start-up (next item).

### The salt-minion hangs at start-up on `lspci`

While it starts, the salt-minion collects grains, including GPU details read with `lspci`. On some virtual hardware `lspci` hangs, the minion never becomes ready, and the check above restarts it again and again. Look for a long-running `lspci`:

```bash
ps -eo pid,etime,cmd | grep '[l]spci'
```

Switch off the GPU grains, a standard Salt minion setting, and restart the minion:

```bash
echo 'enable_gpu_grains: False' | sudo tee /etc/salt/minion.d/90-no-gpu-grains.conf
sudo systemctl restart salt-minion
```

### No connection records reach the platform

If `scripts/verify.sh network` reports no connection records while Zeek is running, check that the platform's own Elastic Agent is installed on the manager (`systemctl status elastic-agent`); it carries Zeek's logs into Elasticsearch. If it is missing, `sudo salt-call state.apply elasticfleet.install_agent_grid` installs it.

### Other problems

| Symptom | Check |
| --- | --- |
| Installer: "this host cannot find the platform by name" | Add the platform to `/etc/hosts`, as the message shows |
| Installer: "CA certificate analytics/certs/so-ca.crt is missing" | Copy `/etc/pki/ca.crt` from the manager to that path |
| Installer: "this is the Security Onion machine" | Only the platform step runs on the manager; run the other parts on their own machines |
| `verify.sh platform` reports rules switched off | Rules imported before the enable setting: enable them once under Detections (`sudo platform/apply-overlay.sh rules` lists them) |
| Alerts but no tickets | Is the alert at medium severity or above (`TD_TICKET_MIN_SEVERITY`)? Then `scripts/verify.sh ticketing` and `docker logs td-forwarder` |
| Findings on the dashboard but not on the platform | `TD_ES_INGEST_API_KEY` set (not `TD_ES_API_KEY`), and the install command re-run |
| Vulnerability install waits for a long time | Greenbone's data containers copying their data; the installer names them. Allow longer with `TD_GB_WAIT_MINUTES` |
| Endpoint data missing in Hunt | The endpoint's network is in the `elastic_agent_endpoint` host group, TCP 443, 5055 and 8220 to the manager are open, and the agent is healthy in Fleet |
| Honeypot alerts from the scanner | Put the scanner's address in `TD_HONEYPOT_IGNORE_IPS` and re-run `scripts/install.sh honeypot`, or leave the honeypot out of scan targets |

## 9. After installation: customizing

- **Console pages:** edit `platform/branding/banner.md` and `motd.md`, then re-run the platform step.
- **Logo, name and colours** of the TechDetechtives pages: see [branding/README.md](../branding/README.md).
- **Detections:** add Sigma rules to `platform/detections/sigma/`, Suricata rules to `platform/detections/suricata/` (SIDs 1900001 to 1900999 are reserved for this rule set), YARA rules to `platform/detections/yara/`, then re-run the platform step. Pair each new Sigma rule with a test in `platform/detections/validation.yml` ([DETECTION-VALIDATION.md](DETECTION-VALIDATION.md)); `scripts/verify.sh repo` checks that you did. Sigma rules match ingested logs, Suricata rules match network traffic, and YARA rules match files extracted from traffic.
- **More community rules:** [DETECTION-COVERAGE.md](DETECTION-COVERAGE.md#turning-on-more-of-the-community-rules).
- **Notebooks:** add them under `analytics/notebooks/`. New notebooks in that folder are GPL-3.0 if they build on the existing ones. Field names follow ECS, as on the platform; [FIELD-MAPPING.md](FIELD-MAPPING.md) maps HELK's field names to them.
- **Platform settings** (retention, sensors, integrations): use the console's Administration, Configuration screen. Those settings are stored by the platform and survive upgrades.

The bundled notebooks:

| Notebook | What it shows |
| --- | --- |
| `01_connect_and_explore` | Connection check, available data sets, first Spark SQL query, regular-interval connections |
| `02_process_creation_hunt` | Rare parent-child pairs, long command lines, decoding encoded PowerShell |
| `03_logon_to_process_sql_join` | Spark SQL join of network logons to the processes they started |
| `04_process_tree_graph` | Process ancestry graph and the tree under a suspicious process |
