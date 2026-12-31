<a href="https://cyber-defence.io"><picture><source media="(prefers-color-scheme: dark)" srcset="images/logo-dark.svg"><img src="images/logo-light.svg" alt="UK Cyber Defence" align="right" width="100" height="100"></picture></a>

# Wazuh Rules — UK Cyber Defence [![UK Cyber Defence][brand-shield]][site-url]
> The detection rules running on UK Cyber Defence's own Wazuh cluster, shared openly so that every Wazuh user can put them to work.

[![Stars][stars-shield]][stars-url]
[![Forks][forks-shield]][forks-url]
[![Licence][license-shield]][license-url]
[![Last commit][commit-shield]][commit-url]
[![CI][ci-shield]][ci-url]
[![Wazuh 4.14][wazuh-shield]][wazuh-url]
[![MITRE ATT&CK][mitre-shield]][mitre-url]
[![Community][matrix-shield]][matrix-url]
[![Visit us][site-shield]][site-url]

<p align="center">
  <a href="https://cyber-defence.io"><strong>UK Cyber Defence »</strong></a>
  <br />
  <a href="https://documentation.wazuh.com/4.14/">Wazuh Docs</a> · <a href="https://attack.mitre.org/">MITRE ATT&amp;CK</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh-zeek-node">Zeek Node</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh-zeek-pinode">Zeek Pi Node</a> · <a href="https://github.com/UK-Cyber-Defence/wazuh/issues">Report an issue</a>
</p>

Custom [Wazuh](https://wazuh.com/) rules, decoders and CDB lists maintained by **UK Cyber Defence** and deployed on its production Wazuh cluster. They extend the stock Wazuh 4.14 ruleset with detections for further products, cloud services and threats, mapped to [MITRE ATT&CK](https://attack.mitre.org/) where it applies.

This document starts with how to deploy the ruleset. [Rule Coverage](#rule-coverage) describes what the rules detect and where they came from, and [Repository Contents](#repository-contents) lists every file.

## Support

If you need support, please reach out to us [here](https://www.cyber-defence.io/services/wazuh-consulting)

## Deployment

### Quick Start

On a Wazuh 4.x cluster, deploy in this order:

1. Clone this repository (and, for UK Cyber Defence's own cluster, the private client repository `wazuh-private`) onto the master node.
2. On **every** node, master and workers, declare the CDB lists the rules use. The cluster never copies `ossec.conf`, and a rule whose list is not declared is dropped.
3. On the master only, deploy this repository without a restart, then the private repository, which restarts the manager once with the complete ruleset.

```bash
git clone https://github.com/UK-Cyber-Defence/wazuh.git
sudo ./wazuh/tools/declare-lists.sh --no-restart lists seed-lists   # on the master and on each worker
sudo ./wazuh/deploy.sh --dry-run                                     # optional: show what would change
sudo ./wazuh/deploy.sh --no-restart                                  # master only
sudo ./wazuh-private/deploy.sh                                       # master only; restarts the manager
```

Without the private repository, run `sudo ./wazuh/deploy.sh` on its own; it restarts the manager itself. If a list is not declared, `deploy.sh` stops before changing anything and prints the `declare-lists.sh` command to run. Several rule sets also need something on the endpoint or log source before they can fire; see [Prerequisites](#prerequisites).

### What deploy.sh Does

`deploy.sh` installs this repository onto a Wazuh manager. Run it on the cluster **master** node only; the master replicates `etc/rules`, `etc/decoders` and `etc/lists` to the workers. `--dry-run` shows what would change without changing anything. The script:

1. Refuses to run unless it is root, Wazuh is installed, the node is not a cluster worker and the clone has no uncommitted changes (`--allow-dirty` overrides the last check).
2. Rejects symlinks, special files, unsafe file names and non-XML files in `rules/` or `decoders/`.
3. Backs up `etc/rules`, `etc/decoders` and `etc/lists` to `/var/ossec/backup/ruleset-deploy/` (root only, last 20 kept).
4. Installs only the files that have changed, atomically, as `wazuh:wazuh` mode `0660` (the Wazuh default, which keeps API and dashboard rule editing working).
5. Installs each list in `seed-lists/` only if it does not already exist on the manager. These are allowlists and feed-filled lists that each environment maintains, so the script never overwrites or removes them.
6. Removes files it installed on a previous run that are no longer in the repository, and any file listed in `retired.txt` (the superseded and duplicate files removed from this repository). It never removes any other file, and it never removes a list that `ossec.conf` still declares.
7. Runs `wazuh-analysisd -t`. It rolls back to the backup and stops on any error, or if the deployment causes a rule or list that was loading before to be dropped (warnings 1103 and 7616). Drops that were already present before the run are reported but do not stop it.
8. Restarts `wazuh-manager` and checks it is active, rolling back if it does not come back. Use `--no-restart` to skip this step.

Each run is logged with UTC timestamps to `/var/log/wazuh-ruleset-deploy.log`, and a lock stops two deployments overlapping.

### Private Client Rules

When the private client rules are deployed as well, deploy this repository first without a restart, then the private one, so the manager restarts once with the complete rule set:

```bash
sudo ./wazuh/deploy.sh --no-restart
sudo ./wazuh-private/deploy.sh
```

### CDB Lists

CDB lists are referenced from `ossec.conf` by path (for example `etc/lists/known-scanners`). The compiled `.cdb` files are built by `wazuh-analysisd` when the manager restarts, so they are deliberately not kept in this repository.

`deploy.sh` installs list files but does not edit `ossec.conf`. `tools/declare-lists.sh` adds any missing `<list>` declarations to the `<ruleset>` block for lists in `lists/` or `seed-lists/`, tests the configuration (restoring `ossec.conf` if the test fails) and restarts the manager. The cluster never copies `ossec.conf`, so run it on **every** node, workers included.

Declare new lists **before** deploying the rules that use them. A rule whose list is not declared is dropped, so `deploy.sh` checks the declarations before it changes anything: if a list the rules use is not declared, it stops and prints the command below. Declaring a list before its file arrives is harmless; `declare-lists.sh` reports such a list as not on the manager yet, and `deploy.sh` installs it:

```bash
sudo ./wazuh/tools/declare-lists.sh --dry-run lists seed-lists   # show what would be added
sudo ./wazuh/tools/declare-lists.sh --no-restart lists seed-lists   # on the master and on each worker
sudo ./wazuh/deploy.sh                                                 # then deploy on the master
```

To retire a list, delete its `<list>` line from `ossec.conf` on every node and check the configuration with `wazuh-analysisd -t`. While a list is still declared, `deploy.sh` keeps its file on the manager and says so; once the declaration has gone, the next deployment removes the file.

## Prerequisites

- [Wazuh](https://wazuh.com/) 4.x or later
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) deployed on monitored endpoints (Windows, Linux, or macOS) for Sysmon-based rules. The technique rules (`rules/*MITRE_TECHNIQUES_FROM_SYSMON_EVENT*.xml`) read the rule name that the Sysmon configuration gives an event, and expect the names [sysmon-modular](https://github.com/olafhartong/sysmon-modular) uses. The other Sysmon rules read the event itself and work with any configuration that logs it
- Office 365 and/or AWS integrations configured in Wazuh for the corresponding cloud rules
- Google Workspace audit log ingestion via the Wazuh gcloud module or custom integration for Google Workspace rules
- Microsoft Purview audit log ingestion via the Wazuh Office 365 module or syslog forwarding for Purview rules
- Forcepoint syslog forwarding configured for Forcepoint rules
- Proofpoint TAP API integration or syslog forwarding configured for Proofpoint rules
- Sysmon for Linux, Suricata with the ThreatDefence ruleset, the SOCFortress YARA scan, Apache or Nginx access logs, the PingCastle active response and the Sysmon watchdog for the corresponding SOCFortress rules (see [`SOCFORTRESS_SYNC.md`](SOCFORTRESS_SYNC.md#what-each-import-needs))
- The log sources and collectors listed in [`COMMUNITY_RULES.md`](COMMUNITY_RULES.md#what-each-technology-needs) for the UniFi, MikroTik, WatchGuard, Cisco Catalyst 1200, ClearPass, QNAP, FileZilla, 1Password, Atlassian, Proxmox, Cowrie and Linux CVE rules
- A [UK Cyber Defence Zeek node](https://github.com/UK-Cyber-Defence/wazuh-zeek-node) (or another Zeek writing JSON logs that a Wazuh agent reads from `/opt/zeek/logs/current/`) for the Zeek rules; see [Zeek Network Sensor Rules](#zeek-network-sensor-rules)
- A [Pulse Decoy](https://github.com/UK-Cyber-Defence/pulse-decoy) honeypot sensor whose local Wazuh agent reads its event file for the Pulse Decoy rules; see [Pulse Decoy Honeypot Rules](#pulse-decoy-honeypot-rules)

## Rule Coverage

The `rules/`, `decoders/` and `lists/` folders hold the production UK Cyber Defence ruleset. They were last synchronised from the live manager on **2026-11-30** and then cleaned, so deploying them brings the manager up to this clean state. Rules scoped to individual customers (agent labels, host names, user accounts or addresses) are kept in a separate private repository and deployed alongside this one. In public comments, customer and host names appear as `[customer]`, `[host]`, `[account]` and `[address]`. The ruleset contains no duplicate rule IDs, repeated rules, superseded files, or duplicated decoders and list entries; [`RULE_ID_COLLISIONS.md`](RULE_ID_COLLISIONS.md) records what was removed and why, and `tools/check-duplicates.py` checks that it stays that way.

Besides UK Cyber Defence's own detections, the ruleset includes the rules published on the [Wazuh blog](https://wazuh.com/blog/) from 2016 to December 2026 ([Wazuh Engineering Blog Rules](#wazuh-engineering-blog-rules)), the current [SOCFortress ruleset](#socfortress-rules), and rules for further products from community repositories ([Community Rules](#community-rules)).

### Forcepoint Rules

**File:** `rules/107250-Forcepoint.xml` · **Decoder:** `decoders/Forcepoint.xml` · **Rule IDs:** 107250–107254 · **5 rules**

Detects security-relevant events from Forcepoint appliances including blocked traffic, failed authentication, system errors, and password changes. A custom decoder is included to parse Forcepoint traffic, system, and audit log formats.

#### Detection Categories

| Category | Examples |
|---|---|
| Traffic — Blocked Connections | Connection attempts blocked by Forcepoint policy |
| Audit — Failed Actions | Failed administrative or user actions |
| System — Errors | Error conditions reported by Forcepoint components |
| Audit — Password Changes | Password change events |

#### Severity Levels

| Level | Meaning | Count |
|-------|---------|-------|
| 0 | Base rule (internal grouping) | 1 |
| 13 | Very high-severity event | 2 |
| 14 | Critical event | 1 |
| 15 | Maximum-severity event | 1 |

---

### Google Workspace Audit Log Rules

**File:** `rules/108500-google_workspace.xml` · **Rule IDs:** 108500–108599 · **10 rules**

Provides base detection for Google Workspace audit events ingested via the Wazuh gcloud module or a custom integration.

#### Covered Applications

| Application | Description | Rule ID |
|---|---|---|
| *(all)* | Base Google Workspace audit event | 108500 |
| `drive` | Google Drive file operations | 108501 |
| `admin` | Admin console activities | 108510 |
| `login` | Authentication events | 108520 |
| `token` | OAuth token activities | 108530 |
| `groups` | Google Groups management | 108540 |
| `rules` | DLP and alerting rules | 108550 |
| `user_accounts` | User account management | 108560 |
| `mobile` | Mobile device management | 108570 |
| `saml` | SAML SSO events | 108580 |

#### MITRE ATT&CK Coverage

`T1078` `T1136` `T1528`

---

### Microsoft Purview Rules

**File:** `rules/108600-Microsoft_Purview.xml` · **Decoder:** `decoders/Microsoft_Purview.xml` · **Rule IDs:** 108600–108699 · **29 rules**

Detects security-relevant events from Microsoft Purview ingested via the Wazuh Office 365 module or syslog forwarding. A custom decoder is included to parse syslog-forwarded Purview events.

#### Covered Areas

| Area | Description | Rule IDs |
|---|---|---|
| *(all)* | Base Purview event (JSON / syslog) | 108600–108601 |
| DLP | Data Loss Prevention policy matches and changes | 108610–108614 |
| Sensitivity Labels | Information protection label events | 108620–108623 |
| Insider Risk Management | Insider risk alerts and investigations | 108630–108633 |
| eDiscovery | Content search, export, hold, and case events | 108640–108644 |
| Communication Compliance | Compliance policy alerts and changes | 108650–108651 |
| Records Management | Retention label and policy events | 108660–108662 |
| Audit & Configuration | Audit policy changes and admin role events | 108670–108673 |

#### MITRE ATT&CK Coverage

`T1005` `T1048` `T1078` `T1114.003` `T1562.001`

---

### Proofpoint Rules

**File:** `rules/108700-Proofpoint.xml` · **Decoder:** `decoders/Proofpoint.xml` · **Rule IDs:** 108700–108792 · **22 rules**

Detects security-relevant events from Proofpoint email security products ingested via a direct API integration (e.g. the Proofpoint TAP API) or syslog forwarding. A custom decoder is included to parse syslog-forwarded Proofpoint events.

#### Covered Areas

| Area | Description | Rule IDs |
|---|---|---|
| *(all)* | Base Proofpoint event (JSON / syslog) | 108700–108701 |
| Messages | Blocked, delivered, and quarantined threat messages | 108710–108712 |
| Phishing | Phishing attempts and delivered phishing | 108720–108721 |
| Malware | Malware attachments and URLs | 108730–108731 |
| Impostor / BEC | Business Email Compromise and impostor detection | 108740–108741 |
| Click Protection | Blocked and permitted clicks on malicious URLs | 108750–108751 |
| Spam | Spam detection and delivered spam | 108760–108761 |
| DLP | Email Data Loss Prevention policy violations | 108770–108771 |
| Quarantine | Quarantine actions and releases | 108780–108781 |
| Admin / Config | Policy changes and allow list modifications | 108790–108792 |

#### MITRE ATT&CK Coverage

`T1048` `T1204.001` `T1204.002` `T1534` `T1562.001` `T1566` `T1566.001` `T1566.002`

---

### Data Loss Prevention (DLP) Rules

**File:** `rules/117631-Data_Loss_Prevention.xml` · **Rule IDs:** 107150–117821 · **200 rules**

Detects data exfiltration, unauthorised transfers, and sensitive-data exposure across Windows, Linux, and macOS endpoints, as well as cloud platforms.

#### Detection Categories

| Category | Examples |
|---|---|
| Large / Bulk File Transfers | `robocopy`, `xcopy` from sensitive directories |
| Cloud Storage Exfiltration | `rclone`, MEGA tools, AWS S3 / Azure / GCP CLI uploads |
| Email-based Exfiltration | Command-line email with attachments |
| USB / Removable Media | File copies to removable drives, new USB device registration |
| Network-based Exfiltration | HTTP uploads, FTP/SCP/SFTP transfers, netcat/socat tunnels |
| DNS-based Exfiltration | DNS tunnelling tools (`iodine`, `dnscat2`) |
| Sensitive Data Pattern Exposure | Searches for credentials, PII, and financial data |
| Database Exfiltration | Database export utilities (`mysqldump`, `pg_dump`, `bcp`) |
| Steganography / Covert Data Hiding | Steganography tools, alternate data streams |
| Print / Screenshot Data Theft | Screen capture utilities |
| Clipboard Data Theft | Clipboard access and monitoring |
| Encrypted / Encoded Exfiltration | Data encoding or encryption prior to transfer |
| Office 365 / Cloud DLP | Sensitive file downloads, external sharing, mail-flow rule changes |
| AWS DLP | S3 bucket access and policy modifications |
| Frequency-based Alerts | Repeated or high-volume exfiltration activity |

#### Supported Data Sources

- **Windows Sysmon** — Events 1, 3, 10, 11, 12, 13, 15, 22, 23
- **Linux Sysmon** — Events 1, 3, 11, 23
- **macOS Sysmon** — Events 1, 3, 11, 23
- **Office 365** audit logs
- **AWS CloudWatch** logs

#### MITRE ATT&CK Coverage

Rules are mapped to the following techniques:

`T1003.002` `T1003.004` `T1003.006` `T1016` `T1021` `T1021.001` `T1021.002` `T1021.004` `T1036.008` `T1040` `T1046` `T1047` `T1048` `T1048.003` `T1053.005` `T1059` `T1059.001` `T1068` `T1071` `T1071.004` `T1078` `T1078.001` `T1082` `T1087.002` `T1090` `T1102` `T1105` `T1110` `T1110.001` `T1110.003` `T1133` `T1187` `T1190` `T1200` `T1210` `T1218` `T1219` `T1489` `T1496` `T1529` `T1543.003` `T1552` `T1557.003` `T1558.003` `T1565` `T1567.002` `T1568.002` `T1569.002` `T1570` `T1572` `T1595` `T1595.002`

### Hive Threat Intelligence Indicators

**File:** `rules/999000-hive_indicators.xml` · **Lists:** `lists/hive/` · **Rule IDs:** 999000–999070 (range reserved to 999089) · **33 rules**

Detects activity from the attacker infrastructure recorded by the UK Cyber Defence Hive sensors, published monthly in the Hive Threat Analysis. This edition covers 31 October to 28 November 2026 (UTC). The lists contain attacker infrastructure only and are published for community use (TLP:CLEAR).

#### Indicator Lists

| List | Entries | Contents |
|---|---:|---|
| `lists/hive/hive-attacker-ips` | 34 | Inbound attacker addresses and /24 prefixes: RDP, SSH, SIP and Redis attackers, including the Ayosoft and Banatsync ranges |
| `lists/hive/hive-3xk-ranges` | 159 | 3xK Tech GmbH (AS200373) /24 prefixes from the November 2026 Cisco ASA VPN reconnaissance wave |
| `lists/hive/hive-payload-hosts` | 12 | Hosts that served malware payloads to intruders, matched as outbound destinations |
| `lists/hive/hive-malware-sha256` | 4 | SHA-256 hashes of files dropped or fetched by intruders |
| `lists/hive/hive-hassh` | 2 | SSH client fingerprints (HASSH), including the mdrfckr botnet client |
| `lists/hive/hive-tollfraud-numbers` | 19 | Numbers dialled in SIP toll-fraud test calls, for PBX call barring |

Wazuh lists cannot hold CIDR blocks, so ranges are written as /24 prefixes ending in a dot (for example `45.88.138.:`) and matched with `address_match_key`.

#### Detection Categories

| Block | Rule IDs | Detects | Levels |
|---|---|---|---|
| A | 999000–999011 | Successful and failed logins, web attacks, perimeter and WAF traffic, and Microsoft 365 activity from listed addresses; sustained activity (20 events in 10 minutes) | 5–13 |
| B | 999020–999028 | The same for the 3xK Tech ranges, plus Cisco ASA events | 4–13 |
| C | 999030–999034 | Outbound connections to payload hosts (Sysmon, firewalls, Check Point) and command lines naming them (Sysmon, auditd) | 12 |
| D | 999040–999042 | mdrfckr SSH botnet commands (`chattr -ia .ssh`, `lockr`), rival-malware clean-up and the `kla.sh` loader (auditd) | 10–12 |
| E | 999050–999051 | File integrity monitoring finds a file matching a listed hash | 14 |
| F | 999060 | Suricata SSH events carrying a listed HASSH fingerprint | 8 |
| G | 999070 | Asterisk call attempts to the toll-fraud test numbers | 10 |

Traffic a firewall dropped stays at level 4 or 5, so it is on record without filling the queue. Traffic allowed through is level 10, a successful login is level 13, an outbound connection to a payload host is level 12 and a hash match is level 14.

#### How the rules attach

A Wazuh child rule that matches replaces its parent's alert, and frequency rules count only events whose final alert came from the rule or group they watch. Attached by group, a Hive rule could turn a level 10 brute-force alert into a level 7 Hive alert, or stop the brute-force rule firing at all. So each Hive rule names its parents in `<if_sid>`, built by `tools/hive-parents.py` from the groups in the rule's `hive-parents` comment, and a parent is used only when:

- its level is at or below the Hive rule's level, and
- no frequency rule that counts it alerts above the Hive rule's level.

A Hive match can therefore raise severity or add context; it never lowers an alert or hides an event from a correlation. A single SSH failure from a listed address, for example, keeps rule 5760, so the brute-force rule 5763 still fires. After changing any rules, or after a Wazuh upgrade, rebuild and check the lists, then commit the result:

```bash
python3 tools/hive-parents.py --write   # rebuild from /var/ossec/ruleset/rules and this repository
python3 tools/hive-parents.py           # check only; exits non-zero on any problem
```

Wazuh rejects an `<if_sid>` value of 2,048 characters or more; the tool reports a list over 2,000 characters so the rule can be split before that happens.

#### Deployment

The six lists must be declared in `ossec.conf` on **every** node that analyses events (master, workers and standalone managers), because the cluster never copies `ossec.conf`. A rule whose list is not declared is dropped with only a warning. See [Deployment](#deployment).

#### Data Sources and Dependencies

- Linux authentication, web server, firewall and Suricata logs; Windows Security and Sysmon (events 1 and 3); Microsoft 365; AWS WAF; Check Point and Cisco ASA
- `999060` needs Suricata to log HASSH (`ssh: hassh: yes` in `suricata.yaml`)
- `999070` applies only where Asterisk logs are collected
- `999050`/`999051` need file integrity monitoring with SHA-256 enabled on the monitored paths. They live in `rules/100001-fim_malware_hash_checks.xml`, not the Hive file, so they load before every path-based FIM rule

#### Testing and Upkeep

`tools/test-hive-rules.py` runs 39 checks on a **test** manager (positive matches, clean traffic, preserved severity and brute-force correlation). Windows events are injected into the analysis queue and read back from `archives.json`, so they need `<logall_json>yes</logall_json>`; use `--no-windows` elsewhere.

The lists are regenerated with each monthly Hive Threat Analysis. Entries not seen for 90 days are dropped. Hashes of content-free files must be left out when the malware list is regenerated: the sensor records failed downloads, and the SHA-256 of an empty or newline-only file matches countless harmless files on monitored hosts (on 2026-12-01 the newline hash, `01ba4719…`, was removed after it caused false positives in `999050`). As a safeguard, `999050` and `999051` ignore the hashes of eight content-free files (empty, `\n`, `\r\n`, `\n\n`, a space, a space and newline, a tab and newline, and a single NUL byte) even if a regenerated list contains them.

#### MITRE ATT&CK Coverage

`T1021.001` `T1059` `T1059.004` `T1078` `T1078.004` `T1098.004` `T1105` `T1110` `T1110.001` `T1133` `T1190` `T1204.002` `T1222.002` `T1595` `T1595.002`

---

### Zeek Network Sensor Rules

**Files:** `rules/132700-zeek.xml` (base rule, dispatch and the Wazuh blog rules), `rules/150000-zeek_sensor.xml` and `rules/150200-zeek_ics.xml` (industrial control systems) · **Rule IDs:** 132700–132733, 150000–150142 and 150200–150256 (range reserved to 150999, less Wazuh's own 150100–150103 and 150150) · **32 + 103 + 44 rules** · **Site roles:** read from fields the sensor writes, not from lists (below)

Alerts on network activity seen by the [UK Cyber Defence Zeek node](https://github.com/UK-Cyber-Defence/wazuh-zeek-node), a Zeek 9.0 LTS sensor on Ubuntu 26.04 LTS (bare metal or Docker) whose Wazuh agent forwards Zeek's JSON logs to the managers. No custom decoder is needed: the events are decoded by Wazuh's JSON decoder and `decoders/zz_json_catchall_decoders.xml`, and the rules use Zeek's own field names (`id.orig_h`, `query`, `note`, `seen.where` and so on).

Zeek's records do not name the log they come from, so rules 132710 to 132733 send each event down its own branch by the end of the file path the agent reads (`/dns.log`, `/notice.log`, `/conn_wazuh.log` and so on). The detections hang from those branches. The node keeps the full logs on the sensor and forwards only what the rules use: notices, threat intelligence sightings, DNS, HTTP, TLS, SSH, FTP, SNMP, RDP, software, SMB share mappings, sensor health, and seven filtered logs it writes for Wazuh. `conn_wazuh.log` holds only connections given a reason (`ukcd_reason`), `files_wazuh.log` only executables, scripts, installers and disk images, and `ics_wazuh.log` only the industrial control system operations described [below](#industrial-control-systems). For the Windows rules, `kerberos_wazuh.log` holds only RC4 service tickets, failed pre-authentications, unknown accounts and revoked accounts, `ntlm_wazuh.log` only failed NTLM authentications, `dce_rpc_wazuh.log` only the RPC operations the rules look for (directory replication, remote services and tasks, registry hive saves, WMI method calls, coercion, printer driver installs and Netlogon authentication), and `smb_files_wazuh.log` only executables and scripts opened or written on administrative shares. Rules 132724 to 132726 match both the full and the filtered logs, so a node that forwards the full Kerberos, NTLM or DCE/RPC log raises the same alerts.

The node converts the Hive and malicious-ioc lists in this repository into Zeek intel files every day, so Zeek matches the indicators against every connection, DNS lookup, HTTP host, TLS server name and file hash it sees and writes one `intel.log` line per indicator, place and host pair per hour. Scans and DNS tunnelling are detected by the node's own Zeek scripts and arrive as notices (`UKCD::Port_Scan`, `UKCD::Address_Scan`, `UKCD::DNS_Tunnelling`); Zeek raises them when its five-minute counting interval ends. The node's scripts also report, once per host and service per day, the use of about forty remote access tools (`UKCD::Remote_Access_Tool`), tunnelling and mesh VPN services (`UKCD::Tunnel_Service`) and anonymous file-sharing and paste sites (`UKCD::File_Sharing_Service`), seen in DNS lookups, TLS server names and HTTP hosts; a client's approved tools are listed on the node (`ZEEK_ALLOWED_SERVICE_DOMAINS`) and never reported. They report LDAP passwords sent without TLS (`UKCD::LDAP_Cleartext_Bind`), servers that accept SMB version 1 (`UKCD::SMBv1_In_Use`) and, where the node lists the network's DHCP servers (`ZEEK_DHCP_SERVERS`), any other host answering DHCP (`UKCD::Unknown_DHCP_Server`). Two signatures recognise cryptocurrency miners signing in to a pool.

#### Detection Categories

| Category | Examples | Rule IDs |
|---|---|---|
| Exposure and egress (`conn_wazuh.log`) | Internet host reached an internal administrative or industrial service, internal host used SMB, RDP, an industrial protocol or similar towards the internet, SSH on a non-standard port, SOCKS or IRC to the internet, large upload, long-lived connection, cleartext service | 150000–150005 |
| DNS | Burst of lookups for names that do not exist (DGA), burst of TXT/NULL lookups, unusually long names | 150010–150015 |
| HTTP | Log4Shell in the URL or User-Agent, executable fetched by IP address, PowerShell web requests, path traversal, basic authentication over HTTP, web attack tools (sqlmap, Nikto, Nuclei and others; level 10 from an internal host), downloads by certutil | 150020–150028 |
| TLS | DNS-over-HTTPS services that bypass the network's DNS controls | 150030 |
| Files (`files_wazuh.log`) | Executables and scripts downloaded over HTTP or FTP, executables copied over SMB, executables named as documents or images | 150040–150044 |
| Zeek notices | Port and address scans, SSH and FTP password guessing, SQL injection, certificate and TLS weaknesses, Heartbleed, vulnerable software, DNS tunnelling, Windows shell signatures, capture loss, remote access tools, tunnelling services, file-sharing sites, cryptocurrency mining, LDAP passwords in clear, SMB version 1, rogue DHCP servers, first sightings on plant networks (new devices, new pairs of hosts on industrial services, first uses of write and control operations) | 150050–150074, 150136–150142 |
| Threat intelligence | Listed file hash transferred, connection to a listed address, listed domain contacted, listed attacker connected in | 150075–150079 |
| Services | SSH logins from the internet, SSH guessing in one connection, FTP logins and uploads, default SNMP communities, legacy RDP security, RDP password guessing, new software | 150081–150094 |
| Windows protocols | Administrative share mapped, executable written to one, Kerberoasting, Kerberos and NTLM password spraying, Kerberos account name guessing, sign-ins to disabled accounts, DCSync from a host that is not a domain controller, registry hive dumps, remote service, scheduled task and WMI execution, coerced authentication (PetitPotam, DFSCoerce, ShadowCoerce, PrinterBug), PrintNightmare, Zerologon | 150096–150114, 150120–150135 |
| Sensor health | Packet loss, Zeek errors, sensor degraded or down | 150115–150119 |
| Industrial control systems (`ics_wazuh.log`) | ICS traffic to or from the internet; writes, output commands, stops and starts, program and firmware transfers, configuration changes and sign-ins graded by whether the host is an approved master or engineering workstation; reconnaissance sweeps, password guessing, cleartext and anonymous sign-ins, error bursts from scanning or fuzzing, outstation restarts | 150200–150256 |

#### Severity Levels

| Level | Meaning | Count |
|-------|---------|-------|
| 0 | Base, dispatch and exception rules | 39 |
| 1 | Counting rules for the frequency rules (not stored) | 7 |
| 2 | Wazuh blog rules that match every DNS answer, rejected connection or TLS connection, and routine ICS operations by approved hosts (not stored) | 12 |
| 3 | Records kept for investigation | 9 |
| 5 | Policy findings | 18 |
| 6 | Suspicious activity | 11 |
| 7 | Downloads, PowerShell, sensor problems, ICS changes by engineering workstations, cleartext ICS and LDAP sign-ins | 12 |
| 8 | Likely malicious or risky activity, first sightings on plant networks | 22 |
| 10 | Attacks and intelligence matches, first stop, restart or program transfer between two hosts | 34 |
| 12 | High-importance attacks, credential theft, coerced authentication, ICS operations from the internet or from unapproved hosts that stop, start or reprogram controllers | 13 |
| 14 | Malware hash transferred, successful Heartbleed | 2 |

#### Site roles

Several rules depend on what a host is at the client's site. The sensor holds those roles in its own configuration and writes them on each record, so the rules need no list on the manager. Lists on the manager cannot do this where clients share managers: two sites that use the same private addresses would share one list, and one site's SCADA master would be trusted at the other.

| Sensor setting | Field on the record | Rules | Meaning |
|---|---|---|---|
| `ZEEK_APPROVED_INBOUND_HOSTS` | `resp_approved` (`yes`, `no`) on `conn_wazuh` | 150000 | Internal hosts that may be reached from the internet on an administrative port, such as an SSH bastion or VPN concentrator. Until it is filled in, every such connection alerts. |
| `ZEEK_DOMAIN_CONTROLLERS` | `orig_dc`, `resp_dc` (`yes`, `no`) on `dce_rpc_wazuh` | 150110, 150132 | Domain controllers, which may request directory replication. Fill it in before deploying: the sensor forwards replication calls by default, and every replication between domain controllers alerts until they are listed. Print spooler change notifications are reported only when sent to a listed domain controller (PrinterBug). |
| `ZEEK_ICS_MASTERS` | `ics_src_role` (`master`, `both`) on `ics_wazuh` | 150206–150248 | SCADA servers, HMIs, historians and other hosts that write to and operate the process all day. Their writes, output commands and configuration changes are counted but not stored. |
| `ZEEK_ICS_ENGINEERING` | `ics_src_role` (`engineering`, `both`) on `ics_wazuh` | 150206–150248 | Engineering workstations that program, start, stop and configure controllers. Their changes are kept as level 3 to 7 records rather than raised as attacks. |

A host in neither ICS setting has `ics_src_role` `none`, and every ICS write, command and change from it is treated as coming from an unapproved host. These rules need sensor release 1.0.0-beta.2 or later: an earlier sensor does not write the fields, and its records match none of the rules above.

#### Industrial Control Systems

The node's `ics.zeek` reduces every industrial protocol it decodes to one record per operation in `ics_wazuh.log`, with the same fields whatever the protocol: `ics_protocol`, `ics_category`, `ics_operation`, `ics_detail` (register addresses and values, the DNP3 output and command, the BACnet object, the S7 block, the OPC UA node or user, never a password), `ics_unit`, `ics_status`, `ics_src` (the host that issued the operation), `ics_dst` (the device), `ics_direction` and `ics_repeats`. Zeek's own Modbus, DNP3 and MQTT analysers always feed it, with the addresses and values of Modbus writes, the Modbus diagnostics sub-function and the DNP3 output and command taken from Zeek's own events; with `ZEEK_ICS=yes` the server node also loads the CISA ICSNPP parsers for BACnet, EtherNet/IP and CIP, S7comm and S7comm-plus, OPC UA, PROFINET IO, GE SRTP, Omron FINS, Emerson ROC Plus, HART-IP, BSAP, GENISYS and C37.118 synchrophasors (the Pi node does not yet build them). Industrial ports are also checked at connection level, so an internet host reaching one, or an internal host using one towards the internet, raises 150000 or 150001 whatever the protocol. Reads inside the network are never sent, and the sensor reports an identical operation once per ten minutes (`ZEEK_ICS_REPEAT_MINUTES`) with a count of the repeats, so a plant's polling does not reach the managers. MQTT sign-ins are sent when the broker refuses them or when they cross the perimeter; accepted sign-ins inside the network are every IoT device's routine and are not.

The sensors also remember what they have seen, in a database that survives restarts and upgrades, and report what is new: a device appearing on a listed plant network (150139, only where the sensor's `ZEEK_OT_NETS` is set), two hosts talking over an industrial service for the first time (150140, a possible rogue master), and a host sending a device a write, control, state, program or configuration operation it has never sent that device before (150141, or 150142 at level 10 for a first stop, restart or program transfer). For the first seven days after the database is created (`ZEEK_FIRST_SEEN_LEARN_DAYS`) the sensor learns the plant's normal traffic silently; a change made after that, by an intruder or by an engineer, is reported once.

Rule 132733 sends the log down its own branch. Operations that cross the perimeter are graded first: anything from the internet is level 12 (150200) and an internal host issuing ICS commands to the internet is level 10 (150201). Operations inside the monitored networks are then graded by category and by who issued them:

| Category | Approved master | Engineering workstation | Any other host |
|---|---|---|---|
| `discovery` (identification and enumeration) | 2 (150206) | 2 (150207) | 6 (150208); 10 for 8 or more devices in 5 minutes (150209) |
| `write` (process data) | 2 (150211) | 3 (150212) | 8 (150213) |
| `operate` (DNP3 output commands, HART fixed current, GENISYS controls) | 2 (150216) | 5 (150217) | 10 (150218) |
| `state_change` (stop, start, restart, reset, silencing a device) | 10 (150222) | 7 (150221) | 12 (150223) |
| `program` (logic, block, file or firmware transfer) | 10 (150227) | 7 (150226) | 12 (150228) |
| `config` (configuration and clock changes) | 2 (150231) | 3 (150232) | 8 (150233) |
| `auth` (passwords and sign-ins) | 3 (150236) | 3 (150237) | 10 (150238) |
| `diagnostic` | 2 (150246) | 2 (150247) | 6 (150248) |

Whoever signs in, an OPC UA sign-in over a channel with no security is level 7 (150239) and an anonymous session level 5 (150240). A refused password or sign-in is level 8 (150242), and five from one host within five minutes level 10 (150243). Error responses are counted (150250), and ten distinct errors drawn by one host within two minutes, the pattern of function scanning or protocol fuzzing, are level 10 (150251). A DNP3 outstation reporting that it has restarted is level 6 (150255) and one reporting trouble level 5 (150256).

The rules carry techniques from MITRE ATT&CK for ICS (`T0xxx`) alongside ATT&CK for Enterprise. Wazuh's MITRE database holds Enterprise only, so every ICS rule names at least one Enterprise technique; without one, an alert would carry no MITRE block at all.

#### Changes to the Wazuh Blog Zeek Rules

The blog rules (132700 to 132707) were written for a demonstration in which every Zeek event reached the manager. On a production sensor three of them would raise an alert for every resolved DNS query, rejected connection or TLS connection to a self-signed or expired server, so 132701, 132703, 132706 and 132707 are now level 2 and Zeek's deduplicated notices (150058, 150059) and the scan rules raise those findings. 132704 now counts rejections from one source rather than from all sources together. All the blog rules moved under the matching dispatch rule. See [`WAZUH_BLOG_COVERAGE.md`](WAZUH_BLOG_COVERAGE.md#changes-to-article-code).

#### MITRE ATT&CK Coverage

`T1003.002` `T1003.004` `T1003.006` `T1016` `T1021` `T1021.001` `T1021.002` `T1021.004` `T1036.008` `T1040` `T1046` `T1047` `T1048` `T1048.003` `T1053.005` `T1059` `T1059.001` `T1068` `T1071` `T1071.004` `T1078` `T1078.001` `T1082` `T1087.002` `T1090` `T1102` `T1105` `T1110` `T1110.001` `T1110.003` `T1133` `T1187` `T1190` `T1200` `T1210` `T1218` `T1219` `T1489` `T1496` `T1529` `T1543.003` `T1552` `T1557.003` `T1558.003` `T1565` `T1567.002` `T1568.002` `T1569.002` `T1570` `T1572` `T1595` `T1595.002`

ATT&CK for ICS: `T0812` `T0814` `T0816` `T0831` `T0836` `T0843` `T0845` `T0846` `T0848` `T0855` `T0857` `T0858` `T0859` `T0864` `T0881` `T0883` `T0886` `T0888` `T0889`

---

### Pulse Decoy Honeypot Rules

**File:** `rules/110500-pulse_decoy.xml` · **Rule IDs:** 110500–110560 (range reserved to 110599) · **23 rules** · **Tests:** `tests/pulse-decoy-samples.jsonl`

Alerts on activity recorded by [Pulse Decoy](https://github.com/UK-Cyber-Defence/pulse-decoy), UK Cyber Defence's honeypot sensor for Ubuntu and Windows. A sensor presents decoys in five classes (corporate application servers, corporate networking devices, retail industrial control systems, critical infrastructure control systems and maritime vessel control systems) and writes one JSON object per event to `/var/log/pulse-decoy/events.jsonl` (`C:\ProgramData\PulseDecoy\logs\events.jsonl` on Windows). The Wazuh agent installed on the sensor reads that file with `log_format json`; the sensor's installers add the `<localfile>` block. No custom decoder is needed: the sensor writes `srcip`, `srcport`, `dstip`, `dstport`, `srcuser` and `protocol` at the top level, where Wazuh's JSON decoder maps them onto its static fields, and everything specific to the sensor under `pulse_decoy`.

Nothing legitimate talks to a decoy, so first contact is already level 7. The rules follow the sensor's own levels: credential use and commands are levels 10 to 12, and anything that would change a physical process or a vessel's navigation is level 13. Base rule 110500 (level 0) matches every sensor event by its `pulse_decoy.event_id`, and one child per event type carries the level. Events from the sensor's `known_sources` (authorised scanners such as the SOC's Nessus host) are capped at level 3 by the sensor and fall through to 110540; the hash-capture and correlation rules test `pulse_decoy.level` so that a credentialed scan from a known source never raises them.

| Category | What it detects | Rule IDs | Level |
|---|---|---|---|
| Sensor health | Heartbeat every five minutes, start and stop, decoys that fail to start | 110501–110503 | 3, 5, 7 |
| Contact | Connections and requests to any decoy, malformed input, sources flooding a decoy | 110510, 110512, 110513 | 7, 6, 7 |
| Credentials | Login attempts, logins accepted into an emulated shell, crackable NetNTLM, Kerberos, PostgreSQL, MySQL and VNC responses captured | 110520, 110521, 110526 | 10, 11, 12 |
| Intrusion | Commands, payload downloads and uploads, exploit patterns, port forwarding and FTP bounce | 110522–110525 | 10–12 |
| Operational technology and vessels | OT reconnaissance, writes and setpoints, run-state and operate commands, navigation data injection | 110530–110533 | 10, 13 |
| Known sources | Activity from an authorised scanner or test host | 110540 | 3 |
| Correlation | Ten login attempts from one source in two minutes; one source contacting six decoys in five minutes | 110550, 110551 | 12, 11 |
| Sensor containment | The sensor's own account tried to open an outbound connection, which its host firewall blocked and logged to the kernel log (prefix `pulse-decoy egress blocked: `). A decoy only ever answers, so this should never occur; the sensor host itself is then suspect | 110560 | 12 |

Absence of the heartbeat (110501) is how a stopped or disconnected sensor shows; Pulse watches for it. Session ends (110511) are level 3.

#### MITRE ATT&CK Coverage

`T0816` `T0830` `T0836` `T0855` `T0856` `T0858` `T0888` `T1046` `T1059` `T1078` `T1105` `T1110` `T1110.001` `T1187` `T1190` `T1572`

### Wazuh Engineering Blog Rules

All 97 Wazuh engineering blog articles published between 2024-12-01 and 2026-11-30 were reviewed against this ruleset, the private client rules and the stock Wazuh 4.14 ruleset on 2026-12-01. 63 articles had rules this ruleset lacked. Their 465 missing rules are in `rules/<ID>-<topic>.xml`, one file per article, with IDs 130000 to 136799 (the one Yeti rule is 942008 in `900000-cyber_defence_rules.xml`). Supporting decoders are in `decoders/<topic>_decoders.xml`.

On 2026-12-22 the review was extended to every article on the blog. The remaining 127 articles that contain Wazuh rules (published from 2016 to November 2024, in December 2026, and one filed under news) were compared with this ruleset, the private client rules and the stock Wazuh 4.14 ruleset in the same way and then read rule by rule. 88 articles had rules this ruleset lacked; their 450 rules are in IDs 136900 to 145799, one file per article (145200 to 145299 is unused). 33 articles were left out because the ruleset already detects the same thing, because the rules are tutorial examples or operational monitoring rather than detections, or because they were written for log formats Wazuh no longer uses; six more were already covered rule for rule. Where testing showed a fault, the article code was changed: rules that would never fire, rules that fired on every event of a kind, regular expressions that could stall `wazuh-analysisd`, and decoders that clashed with existing ones. The 28 known-malware hashes in these articles are in `lists/malicious-ioc/malware-hashes`, and the BYOVD rules use driver hash lists built from the [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) project (Apache-2.0).

[`WAZUH_BLOG_COVERAGE.md`](WAZUH_BLOG_COVERAGE.md) lists every article, what was already covered, the load-order checks and the corrections made to article code.

Each rule needs the log source or agent configuration its article describes. Rules that alert when something is not on an allowlist (AWS console logins and access keys, USB disks on controlled hosts, Zeek DNS answers) are opt-in. They fire only for AWS accounts, hosts or client networks listed in the matching enrolment list in `seed-lists/`, so they stay silent until each allowlist has been filled in and the account, host or network has been enrolled.

### SOCFortress Rules

Much of this ruleset began as the [SOCFortress ruleset](https://github.com/socfortress/Wazuh-Rules). It was compared rule by rule with the current SOCFortress repository on 2026-12-01, and the 792 rules that were missing have been imported. They comprise the Agentic AI Attacks detections (IDs 210000 to 213999, from [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)), PingCastle findings (700400), Sysmon sensor health (200600, in `rules/sysmon_sensor_health_rules.xml`), ETW autologger tampering in the Sysmon Event 12 to 14 files, 59 PowerShell script-block detections (101400 to 101458), one Sysmon Event 1 rule (101283) and three Linux Sysmon noise rules (114139 to 114141). [`SOCFORTRESS_SYNC.md`](SOCFORTRESS_SYNC.md) records the comparison, what each rule needs on the endpoint or log source, the changes made on import, and four faults in existing rules that the testing found and fixed. The most significant is that the Linux Sysmon chain (114131) had never fired; Linux hosts running Sysmon for Linux will start to alert once this version is deployed. On 2026-12-23 the SOCFortress technique rules whose Sysmon rule names only the SOCFortress Sysmon configuration writes were removed, or (nineteen of them, in `rules/100629-sysmon_process_detections.xml`) rewritten to read the command line, because the rule names seen from the endpoints here are those of sysmon-modular; [`SOCFORTRESS_SYNC.md`](SOCFORTRESS_SYNC.md) lists them so that a later comparison does not bring them back.

### Community Rules

On 2026-12-04, GitHub was searched for Wazuh rule repositories updated in the previous twelve months, looking for log sources that neither this ruleset nor the stock Wazuh ruleset covered. 233 rules from 13 permissively licensed repositories were imported, with IDs 220000 to 221307:

| Technology | Rule file | Decoders |
|---|---|---|
| Ubiquiti UniFi (CEF export) | `rules/220000-unifi.xml` | `decoders/00-unifi_decoders.xml` |
| MikroTik RouterOS | `rules/220100-mikrotik.xml` | `decoders/mikrotik_decoders.xml` |
| WatchGuard Firebox | `rules/220200-watchguard.xml` | `decoders/watchguard_decoders.xml` |
| Cisco Catalyst 1200 switches | `rules/220400-cisco_catalyst_1200.xml` | `decoders/cisco_catalyst_1200_decoders.xml` |
| Aruba ClearPass | `rules/220500-aruba_clearpass.xml` | `decoders/aruba_clearpass_decoders.xml` |
| QNAP NAS | `rules/220600-qnap.xml` | `decoders/qnap_decoders.xml` |
| FileZilla Server | `rules/220700-filezilla.xml` | `decoders/filezilla_decoders.xml` |
| 1Password | `rules/220800-onepassword.xml` | `decoders/onepassword_decoders.xml` |
| Atlassian Cloud | `rules/220900-atlassian.xml` | `decoders/atlassian_decoders.xml` |
| Proxmox VE and Backup Server | `rules/221000-proxmox.xml` | `decoders/proxmox_decoders.xml` |
| Cowrie honeypot | `rules/221100-cowrie.xml` | stock `json` |
| CVE-2026-43284 (Dirty Frag) | `rules/221200-dirty_frag.xml` | stock `auditd` |
| CVE-2026-31431 (Copy Fail) | `rules/221300-copy_fail.xml` | stock `auditd` |

[`COMMUNITY_RULES.md`](COMMUNITY_RULES.md) records how the search was done, what each technology needs, the corrections made to five of the sources, the candidates that were rejected and why, and the tests. Each imported file names its source and licence in its header, and the licences are in `licenses/`.

### UK Cyber Defence Estate Rules

On 2026-12-05, rules were written for services in UK Cyber Defence's own estate that neither the stock Wazuh ruleset nor any community repository covered. They use IDs 230000 to 230699, and 230700 to 230999 are free for further estate rules. Each log format was taken from the product's own source code.

| Technology | Rule file | Decoders |
|---|---|---|
| HAProxy | `rules/230000-haproxy.xml` | `haproxy_decoders.xml` |
| keepalived (VRRP) | `rules/230100-keepalived.xml` | `keepalived_decoders.xml` |
| Matrix (Tuwunel), including failed sign-ins seen by HAProxy, Apache or nginx | `rules/230200-matrix.xml` | `tuwunel_decoders.xml` |
| Gophish | `rules/230300-gophish.xml` | `gophish_decoders.xml` |
| Nagios Core 4 (syslog and `nagios.log`) | `rules/230400-nagios.xml` | `nagios_decoders.xml` |
| OpenSearch security audit log (Graylog Data Node) | `rules/230500-opensearch_audit.xml` | stock `json` |
| Graylog server | `rules/230600-graylog.xml` | `graylog_decoders.xml` |

[`ESTATE_RULES.md`](ESTATE_RULES.md) describes what each file detects, the logging and agent settings each host needs, what was left out and how the rules were tested.

### Client Application Rules

On 2026-12-05, rules were written for applications found across client estates that had no coverage: remote access tools, backup and storage systems, server management controllers, identity and security services, endpoint and web security, and application servers. Carbon Black Cloud, Cortex XDR, Malwarebytes and Kaspersky Security Center followed later the same day, then Netskope and the identity and privileged-access products OneLogin, JumpCloud, Keycloak, authentik, CyberArk, Teleport and AD FS, then Jamf, PRTG, Infoblox, Zoom, Dropbox and Keeper, then the SaaS audit logs of Slack, Salesforce and Box and the Bitwarden and LastPass password managers, then the Traefik and Caddy web servers, Akamai's web application firewall, the Rspamd and SpamAssassin mail filters, and the CrowdSec and Fail2ban intrusion prevention tools. They use IDs 231000 to 235299, 100 per product. On 2026-12-23 rules for attacks on Microsoft IIS and ASP.NET were added in 235300 to 235399, written from the published reports on the December 2026 vulnerabilities NemesIIS (CVE-2026-142748) and iis2bleed (CVE-2026-145705); they add to the Wazuh article's NemesIIS rules in `rules/145700-nemesiis_iis.xml`.

The same change added `decoders/cef_raw_decoders.xml` and rule 101348. CEF lines that arrive without a syslog program name, which is how RFC 5424 senders such as Cortex XDR deliver them, previously matched no decoder and were lost. They now decode, raise 101348 at level 3, and reach the generic severity rules 101346 (level 7) and 101347 (level 10) in the same way as CEF with a BSD syslog header. This means header-less CEF from vendors without their own rules will start to appear as alerts.

| Technology | Rule file | Decoders |
|---|---|---|
| Remote access tools (service installs for about 40 products, ScreenConnect, RealVNC, Splashtop, LogMeIn, TeamViewer, AnyDesk) | `rules/231000-remote_access_tools.xml` | `remote_access_tools_decoders.xml`, stock event channel |
| Veeam Backup &amp; Replication | `rules/231100-veeam.xml` | stock event channel |
| NetApp ONTAP | `rules/231200-netapp_ontap.xml` | `netapp_ontap_decoders.xml` |
| Nutanix Prism | `rules/231300-nutanix.xml` | `nutanix_decoders.xml` |
| Dell iDRAC | `rules/231400-idrac.xml` | `idrac_decoders.xml` |
| HPE iLO | `rules/231500-ilo.xml` | `ilo_decoders.xml` |
| Okta | `rules/231600-okta.xml` | stock `json`, collector `tools/collectors/okta_system_log.py` |
| Cisco Duo | `rules/231700-duo.xml` | stock `json` (replaces `200930-duo.xml`) |
| Cisco Umbrella | `rules/231800-cisco_umbrella.xml` | Wazuh AWS module |
| Bitdefender GravityZone | `rules/231900-gravityzone.xml` | `CEF_decoders.xml` |
| SentinelOne | `rules/232000-sentinelone.xml` | `sentinelone_decoders.xml`, `CEF_decoders.xml` |
| Zscaler Internet Access (web, firewall and admin audit NSS feeds) | `rules/232100-zscaler.xml` | stock `json` |
| Apache Tomcat | `rules/232200-tomcat.xml` | `tomcat_decoders.xml`, stock `web-accesslog` |
| Carbon Black Cloud (alerts and audit log) | `rules/232300-carbon_black_cloud.xml` | stock `json` |
| Palo Alto Networks Cortex XDR (alerts, management and agent audit) | `rules/232400-cortex_xdr.xml` | `CEF_decoders.xml`, `cef_raw_decoders.xml` |
| Malwarebytes / ThreatDown Nebula | `rules/232500-malwarebytes.xml` | `CEF_decoders.xml`, `cef_raw_decoders.xml` |
| Kaspersky Security Center | `rules/232600-kaspersky_ksc.xml` | `kaspersky_ksc_decoders.xml`, `CEF_decoders.xml`, `cef_raw_decoders.xml` |
| Netskope (alerts, admin audit, cloud-app sign-ins) | `rules/232700-netskope.xml` | stock `json`, collector `tools/collectors/netskope_events.py` |
| OneLogin | `rules/232800-onelogin.xml` | stock `json`, collector `tools/collectors/onelogin_events.py` |
| JumpCloud Directory Insights | `rules/232900-jumpcloud.xml` | stock `json`, collector `tools/collectors/jumpcloud_events.py` |
| Keycloak | `rules/233000-keycloak.xml` | `00-keycloak_decoders.xml` |
| authentik | `rules/233100-authentik.xml` | stock `json`, collector `tools/collectors/authentik_events.py` |
| CyberArk PAM (Vault audit and PTA) | `rules/233200-cyberark.xml` | `CEF_decoders.xml`, `cef_raw_decoders.xml` |
| Teleport | `rules/233300-teleport.xml` | stock `json` |
| AD FS | `rules/233400-adfs.xml` | stock event channel |
| Jamf Pro (access and change management) and Jamf Protect | `rules/233500-jamf.xml` | `00-jamf_pro_decoders.xml`, stock `json` |
| PRTG Network Monitor | `rules/233600-prtg.xml` | `prtg_decoders.xml` |
| Infoblox NIOS (audit, RPZ, Threat Protection) | `rules/233700-infoblox.xml` | `0026-infoblox_decoders.xml` |
| Zoom (sign-ins and admin operations) | `rules/233800-zoom.xml` | stock `json`, collector `tools/collectors/zoom_reports.py` |
| Dropbox team activity | `rules/233900-dropbox.xml` | stock `json`, collector `tools/collectors/dropbox_team_events.py` |
| Keeper Security (ARAM) | `rules/234000-keeper.xml` | `keeper_decoders.xml` |
| Slack Enterprise Grid audit log | `rules/234100-slack.xml` | stock `json`, collector `tools/collectors/slack_audit_logs.py` |
| Salesforce login history and setup audit trail | `rules/234200-salesforce.xml` | stock `json`, collector `tools/collectors/salesforce_audit.py` |
| Box enterprise events | `rules/234300-box.xml` | stock `json`, collector `tools/collectors/box_admin_events.py` |
| Bitwarden organisation events | `rules/234400-bitwarden.xml` | stock `json`, collector `tools/collectors/bitwarden_events.py` |
| LastPass Business events | `rules/234500-lastpass.xml` | stock `json`, collector `tools/collectors/lastpass_events.py` |
| Traefik access log (JSON) | `rules/234600-traefik.xml` | stock `json` |
| Caddy access log (JSON) | `rules/234700-caddy.xml` | stock `json` |
| Akamai App and API Protector / Kona Site Defender (SIEM API) | `rules/234800-akamai.xml` | stock `json`, collector `tools/collectors/akamai_siem.py` |
| Rspamd | `rules/234900-rspamd.xml` | `00-rspamd_decoders.xml` |
| SpamAssassin spamd | `rules/235000-spamassassin.xml` | `spamassassin_decoders.xml`, stock rule 3501 for result lines |
| CrowdSec alerts | `rules/235100-crowdsec.xml` | stock `json` |
| Fail2ban | `rules/235200-fail2ban.xml` | `00-fail2ban_decoders.xml` |
| Microsoft IIS and ASP.NET attacks | `rules/235300-iis_aspnet_attacks.xml` | stock web access log (IIS W3C) and Windows event channel decoders |

[`CLIENT_APPLICATIONS.md`](CLIENT_APPLICATIONS.md) describes what each file detects, what each client must switch on to send the logs, how confident each format is and how the rules were tested.

### Cisco ASA and FTD Rules

**File:** `rules/152140-cisco_asa_vpn_web_server.xml` · **Rule IDs:** 152140–152147 (range reserved to 152149) · **8 rules** · **Tests:** `tests/cisco-asa-samples.jsonl`

Written on 2026-12-17 for [CVE-2026-131524](https://www.cyber-defence.io/tools/cve/CVE-2026-131524), the exploited flaw in the VPN web server of Cisco Secure Firewall ASA and FTD software, and published with our [write-up of the flaw](https://www.cyber-defence.io/insights/cisco-asa-ftd-cve-2026-131524-vpn-web-server-rce) and its [anatomy](https://www.cyber-defence.io/insights/anatomy-of-an-attack-cve-2026-131524-cisco-asa-vpn-web-server). Cisco has published no indicators, so these are behaviour rules on the firewall's own syslog, not exploit signatures. They sit beneath the stock `cisco-asa` and `cisco-ftd` rules. The command rules read messages 111008 and 111010, which are severity 5: send at least severity 5 to the manager or they will never fire.

| Rule ID | Level | What it detects |
|---|---:|---|
| 152140 | 8 | ASA started up (199005). A planned reload logs 199001 first; pair the two in the SIEM |
| 152141 | 3 | Reload command issued (199001), so planned reloads stand apart |
| 152142 | 12 | ASA process crashed and the system recovered (199010) |
| 152143 | 12 | Logging switched off or trimmed from the command line (`no logging host`, `no logging enable`, `clear logging`, `logging message N disable`) |
| 152144 | 12 | WebVPN content imported or reverted from the command line (Line Runner persisted this way, CVE-2024-20359) |
| 152145 | 10 | Local account created or changed with privilege 15 |
| 152146 | 12 | FTD process crashed and the system recovered (199010) |
| 152147 | 8 | FTD started up (199005) |

### Windows SMB Signing and Encryption Rules

**File:** `rules/152150-smb_gmac_mitigations.xml` · **Rule IDs:** 152150–152155 (range reserved to 152159) · **6 rules**

Written on 2026-12-27 for [CVE-2026-126983](https://www.cyber-defence.io/tools/cve/CVE-2026-126983) (Microsoft ADV260003), the AES-GMAC signing flaw in SMB 3.1.1, and published with our [write-up of the flaw](https://www.cyber-defence.io/insights/windows-smb-signing-flaw-cve-2026-126983-no-patch-mitigations) and its [anatomy](https://www.cyber-defence.io/insights/anatomy-of-an-attack-cve-2026-126983-smb-signing-nonce-reuse). They watch Microsoft's mitigations, not the attack: a forged SMB message carries a valid signature, so there is no event to match. They stay useful after Windows is patched.

| Rule ID | Level | What it detects |
|---|---:|---|
| 152150 | 5 | SMB server refused a client that cannot encrypt (event 1003) |
| 152151 | 3 | SMB server audit: a client does not support signing or encryption (events 3021 and 3022) |
| 152152 | 3 | SMB client audit: a server does not support signing or encryption (events 31998 and 31999) |
| 152153 | 3 | An SMB encryption, Multichannel or signing order setting was written |
| 152154 | 10 | `EncryptData`, `RequireEncryption` or `DisableMultiChannel` set back to 0 |
| 152155 | 10 | SMB signing no longer required (`RequireSecuritySignature` set to 0) |

152150 to 152152 need the agent to collect the `Microsoft-Windows-SmbServer/Operational`, `Microsoft-Windows-SMBServer/Audit` and `Microsoft-Windows-SMBClient/Audit` event channels. 152153 to 152155 need Sysmon registry events (event 13) for the `LanmanServer` and `LanmanWorkstation` keys, which many Sysmon configurations leave out. 152154 also fires when somebody turns Multichannel back on for a good reason, such as after the Windows fix is installed. Tested on Wazuh 4.14.11 with this whole repository loaded, by replaying 38 synthetic records (registry writes by reg.exe, PowerShell, WmiPrvSE and svchost) through `wazuh-logtest` with stock rule 60000 reading JSON; not yet run against live Windows events. Event channel records cannot be replayed through the stock decoders, so there is no sample file in `tests/`.

### SynkLoader, Fake IT Support and AzCopy Data Theft Rules

**File:** `rules/152160-synkloader_azcopy.xml` · **Rule IDs:** 152160–152179 (two blocks of ten) · **20 rules**

Written on 2026-12-31 for the fake IT support campaign [described by Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-29-Fake-IT-Support-Campaign-Delivers-SynkLoader-Variants-and-28-Extension-Cloud-Exfiltration.txt) on 29 December 2026, in which the SynkLoader backdoor was installed after contact from a false help desk and about 43.8 GB was sent to Azure storage with AzCopy, and published with our [anatomy of the attack](https://www.cyber-defence.io/insights/anatomy-of-an-attack-synkloader-fake-it-support-azcopy). They also draw on [Expel's analysis](https://expel.com/blog/synkloader-when-you-throw-in-everything-but-the-kitchen-sink/) of the August version, [Tuxxin's notes](https://tuxxin.com/blog/ethersnake-msi-ethereum-c2) on an October installer and [Varonis's article](https://www.varonis.com/blog/azcopy-data-exfiltration) on AzCopy. Fourteen look for behaviour; 152164 to 152168 and 152174 match names, hosts and options that the operators can change.

| Rule ID | Level | What it detects |
|---|---:|---|
| 152160 | 14 | Python in a SynkLoader folder running one of its known scripts |
| 152161 | 12 | Python started from a nine-character folder in `AppData\Local` |
| 152162 | 13 | That Python installing SynkLoader's packages |
| 152163 | 5 | `web3` or `pywinpty` installed anywhere else, for hunting |
| 152164 | 14 | Known file name written |
| 152165 | 14 | Known dropper named on a command line |
| 152166 | 14 | Published staging, command or exfiltration host looked up |
| 152167 | 14 | Windows Installer handling the product "FactAuth" |
| 152168 | 14 | Connection to the published command server address |
| 152169 | 12 | Python or Node.js in a user profile querying a public blockchain service |
| 152170 | 12 | Python in a nine-character profile folder looking up an Azure server or storage name |
| 152171 | 13 | That Python starting a shell, a discovery tool or AzCopy |
| 152172 | 10 | Local files sent to Azure storage with an access token, whatever the program is called |
| 152173 | 13 | The same, run from a user's folder, `ProgramData` or `Temp` |
| 152174 | 15 | The AzCopy command recorded in this campaign |
| 152175 | 13 | Scheduled task that runs from a random folder in a user profile (Security event 4698) |
| 152176 | 6 | AzCopy log created in a user profile |
| 152177 | 12 | AzCopy log deleted by another program |
| 152178 | 4 | Remote-support tool started |
| 152179 | 12 | Installer, script or download within an hour of 152178 on the same computer |

They need Sysmon events 1, 3, 11, 22 and 23 or 26. 152175 needs auditing of Other Object Access Events and 152167 needs only the Application log. 152172 fires on backup jobs that use AzCopy with a token, and 152179 on real help desk sessions: add a level-0 child rule for the ones you know. Installed without the rest of this repository, the file raises three "Signature ID was not found" warnings for parents 117636 and 117699, and still works. Tested on Wazuh 4.14.11 with this whole repository loaded and with the stock rules only, by replaying 83 synthetic records (62 that should fire, 21 that should not), each with single and doubled backslashes, through `wazuh-logtest` with stock rule 60000 reading JSON; not yet run against the malware or live Windows events. Event channel records cannot be replayed through the stock decoders, so there is no sample file in `tests/`.

### Extortion Group Rules (n0n and The Gentlemen)

**File:** `rules/136800-gentlemen_n0n_extortion.xml` · **Rule IDs:** 136800–136819 (range reserved to 136899; 136806 not used) · **19 rules**

Written in December 2026 for the two groups that led that month's rise in leak-site claims, and published with our article [n0n ransomware, The Gentlemen and the December extortion surge](https://www.cyber-defence.io/insights/december-2026-extortion-surge-n0n-the-gentlemen). The rules detect host behaviour described in the published research of Microsoft, ESET, Check Point, Unit 42 and SOCRadar. The Windows rules need Sysmon and sit beneath the stock Sysmon rules 61603, 61608, 61613 and 61615; 136816 needs file integrity monitoring with `report_changes` on `authorized_keys`.

| Rule ID | Level | What it detects | Group |
|---|---:|---|---|
| 136800 | 12 | Scheduled task created with a name The Gentlemen's encryptor uses | The Gentlemen |
| 136801 | 12 | Remote service created by the encryptor's spread module | The Gentlemen |
| 136802 | 13 | Run value `GupdateS`, `GupdateU` or `n0nNote` written | Both |
| 136803 | 15 | Ransom note `README-GENTLEMEN.txt` written | The Gentlemen |
| 136804 | 15 | Ransom note `n0n_READ_ME.txt` or a `.n0n` file written | n0n |
| 136805 | 12 | File written to the n0n staging folder `C:\Users\Public\n0n\` | n0n |
| 136807 | 13 | Volume shadow copies deleted | Both |
| 136808 | 12 | System, Security or Application event log cleared | The Gentlemen |
| 136809 | 12 | Local account `svc_upd` or `svc_reg` created | n0n |
| 136810 | 10 | Host firewall switched off, SMB1 enabled or Network Discovery opened | The Gentlemen |
| 136811 | 8 | Browser started with remote debugging against a named profile folder | n0n |
| 136812 | 12 | A driver abused by the GentleKiller tools is loaded | The Gentlemen |
| 136813 | 10 | Kernel driver file written to a user-writable folder | Both |
| 136814 | 10 | rclone copy, sync or move | Both |
| 136815 | 8 | Cloudflare tunnel started | The Gentlemen |
| 136816 | 14 | n0n operator SSH key (`root@3090-AI`) added to `authorized_keys` | n0n |
| 136817 | 15 | Volume shadow copies deleted with `vssadmin` (136807 repeated below rule 133208, at that rule's level) | Both |
| 136818 | 12 | rclone copy, sync or move started from cmd, PowerShell or Explorer (136814 repeated below rule 117698, at that rule's level) | Both |
| 136819 | 12 | Host firewall disabled with `netsh advfirewall set allprofiles state off` (136810 repeated below rule 134005, at that rule's level) | The Gentlemen |

The article's rule 136806 (a Defender exclusion for a whole drive) is not repeated here, because rule 995813 already detects every Defender exclusion. 136802 chains to stock rule 92300 and 136805 to stock rules 92207 and 92212 as well as to the Sysmon rules, because those stock rules otherwise claim the events first. For the same reason 136805 also chains to the data loss prevention rules 117682 and 117798, which take archives written in a user profile or by a scripting engine. Two older rules of a higher level took events that 136807 and 136814 are meant to name: 133208 (level 15) took `vssadmin delete shadows` and 117698 (level 12) took rclone started from cmd, PowerShell or Explorer. Rules 136817 and 136818, which are not in the article, repeat 136807 and 136814 below those two rules and keep their levels, so the alert carries this file's description and is no less severe than before. The stock level 0 rules 92025 (reg.exe), 92028 (PowerShell running a script), 92042 (netsh) and 92069 (any process started by WmiPrvSE) take those process events before a rule that names only 61603, so since 2026-12-23 every process rule in this file names them as parents too; until then 136810 never fired for a netsh command and none of the process rules fired for a command run over WMI. One existing rule still keeps events these rules would otherwise name: 800202 takes Run values written under HKLM by a program, and its file loads after this one, so it cannot be named as a parent here. Rules 136811, 136812 and 136815 fire on legitimate use and need exceptions for the hosts where that use belongs. Tested on Wazuh 4.14.11 with this whole repository loaded, by replaying Sysmon-shaped events through `wazuh-logtest` and with a live file integrity event for 136816; event channel records cannot be replayed through the stock decoders, so there is no sample file in `tests/`.

## Severity Levels

Rule levels across all files in `rules/`, using the standard Wazuh level meanings:

| Level | Meaning | Count |
|-------|---------|-------|
| 0 | Ignored / base rule | 230 |
| 1 | None | 246 |
| 2 | System low priority notification | 62 |
| 3 | Successful or authorised event | 715 |
| 4 | System low priority error | 66 |
| 5 | User-generated error | 350 |
| 6 | Low-relevance attack | 169 |
| 7 | "Bad word" match | 313 |
| 8 | First-time seen event | 359 |
| 9 | Error from invalid source | 41 |
| 10 | Multiple user-generated errors | 1310 |
| 11 | Integrity checking warning | 22 |
| 12 | High-importance event | 861 |
| 13 | Unusual error (high importance) | 117 |
| 14 | High-importance security event | 115 |
| 15 | Severe attack | 88 |
| 16 | — | 13 |

## Repository Contents

### Rule Files

Rule counts exclude `overwrite="yes"` rules, which redefine built-in Wazuh rules rather than adding new IDs.

| File | Lowest ID | Highest ID | Rules | Overrides |
|---|---:|---:|---:|---:|
| `rules/0685-gworkspace_rules.xml` | 64600 | 64700 | 22 | 0 |
| `rules/100001-fim_malware_hash_checks.xml` | 800037 | 999051 | 3 | 0 |
| `rules/100002-suricata.xml` | 100002 | 100009 | 8 | 0 |
| `rules/100015-detection_rules.xml` | 100015 | 100017 | 3 | 0 |
| `rules/100020-doge_big_balls_ransomware_rules.xml` | 100020 | 100023 | 4 | 0 |
| `rules/100025-frigidstealer_rules.xml` | 100025 | 100029 | 5 | 0 |
| `rules/100030-amazon_aws_cloudwatch.xml` | 100030 | 100049 | 17 | 0 |
| `rules/100050-win_autoruns_rules.xml` | 100050 | 100052 | 3 | 0 |
| `rules/100060-win_sigcheck_rules.xml` | 100060 | 100061 | 2 | 0 |
| `rules/100070-win_logonsessions_rules.xml` | 100070 | 100070 | 1 | 0 |
| `rules/100080-alienvault.xml` | 100080 | 100080 | 1 | 0 |
| `rules/100099-Modsecurity.xml` | 100099 | 100099 | 1 | 0 |
| `rules/100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` | 100100 | 100609 | 102 | 0 |
| `rules/100629-sysmon_process_detections.xml` | 100629 | 101272 | 19 | 0 |
| `rules/101300-win_powershell_rules.xml` | 101300 | 101458 | 70 | 0 |
| `rules/101320-domain_stats_rules.xml` | 101320 | 101325 | 6 | 0 |
| `rules/101335-opencti.xml` | 101335 | 101337 | 3 | 0 |
| `rules/101340-maltrail.xml` | 101340 | 101344 | 5 | 0 |
| `rules/101345-cef_generic.xml` | 101345 | 101348 | 4 | 0 |
| `rules/101350-abuseipdb.xml` | 101350 | 101350 | 1 | 0 |
| `rules/101355-beelzebub.xml` | 101355 | 101355 | 1 | 0 |
| `rules/101360-Synology.xml` | 101360 | 101366 | 7 | 0 |
| `rules/101370-MITRE_TECHNIQUES_FROM_SYSMON_EVENT2.xml` | 101370 | 101370 | 1 | 0 |
| `rules/101375-Sosaso_malware.xml` | 101375 | 101381 | 7 | 0 |
| `rules/102101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT3.xml` | 102101 | 102503 | 40 | 0 |
| `rules/102600-CiscoMeraki.xml` | 102600 | 102612 | 13 | 0 |
| `rules/103000-azure_waf.xml` | 103000 | 103999 | 30 | 0 |
| `rules/104000-azure_expanded_rules.xml` | 104001 | 104003 | 3 | 0 |
| `rules/106101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT7.xml` | 106101 | 106120 | 19 | 0 |
| `rules/107250-Forcepoint.xml` | 107250 | 107254 | 5 | 0 |
| `rules/108000-office365.xml` | 108000 | 108152 | 153 | 0 |
| `rules/108500-Google_Workspace.xml` | 108500 | 108580 | 10 | 0 |
| `rules/108600-Microsoft_Purview.xml` | 108600 | 108673 | 29 | 0 |
| `rules/108700-Proofpoint.xml` | 108700 | 108792 | 22 | 0 |
| `rules/109000-microsoft_defender.xml` | 109000 | 109020 | 15 | 0 |
| `rules/109100-win_sysmon_new_events.xml` | 109203 | 109211 | 9 | 3 |
| `rules/109101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT10.xml` | 109101 | 109113 | 6 | 0 |
| `rules/110010-impacket.xml` | 110010 | 110011 | 2 | 0 |
| `rules/110101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT11.xml` | 110101 | 110123 | 17 | 0 |
| `rules/110500-pulse_decoy.xml` | 110500 | 110560 | 23 | 0 |
| `rules/111101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT12.xml` | 111101 | 111146 | 44 | 0 |
| `rules/112101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT13.xml` | 112101 | 112157 | 55 | 0 |
| `rules/113101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT14.xml` | 113101 | 113140 | 40 | 0 |
| `rules/114101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT15.xml` | 114101 | 114102 | 2 | 0 |
| `rules/114131-sysmon_for_linux_rules.xml` | 114131 | 114200 | 12 | 0 |
| `rules/116101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT17.xml` | 116101 | 116106 | 6 | 0 |
| `rules/117101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT18.xml` | 117101 | 117106 | 6 | 0 |
| `rules/117631-Data_Loss_Prevention.xml` | 107150 | 117821 | 200 | 0 |
| `rules/121201-MITRE_TECHNIQUES_FROM_SYSMON_EVENT6.xml` | 121201 | 121201 | 1 | 0 |
| `rules/130000-blx_stealer.xml` | 130000 | 130003 | 4 | 0 |
| `rules/130100-deerstealer.xml` | 130100 | 130106 | 7 | 0 |
| `rules/130200-defectdojo.xml` | 130200 | 130204 | 5 | 0 |
| `rules/130400-criminal_ip.xml` | 130400 | 130415 | 16 | 0 |
| `rules/130500-hibp.xml` | 130500 | 130500 | 1 | 0 |
| `rules/130800-lynx_ransomware.xml` | 130803 | 130803 | 1 | 0 |
| `rules/130900-trivy_container_images.xml` | 130900 | 130905 | 6 | 0 |
| `rules/131000-peaklight.xml` | 131000 | 131004 | 5 | 0 |
| `rules/131100-lotl_data_exfiltration.xml` | 131100 | 131103 | 4 | 0 |
| `rules/131200-falco.xml` | 131200 | 131207 | 8 | 0 |
| `rules/131300-rapid_scada.xml` | 131300 | 131315 | 16 | 0 |
| `rules/131600-apparmor.xml` | 131600 | 131602 | 3 | 0 |
| `rules/131700-hyper_v.xml` | 131700 | 131708 | 9 | 0 |
| `rules/131800-cmmc.xml` | 131800 | 131800 | 1 | 0 |
| `rules/132000-mamona_ransomware.xml` | 132000 | 132001 | 2 | 0 |
| `rules/132100-auto_color.xml` | 132100 | 132104 | 5 | 0 |
| `rules/132200-dependency_track.xml` | 132200 | 132205 | 6 | 0 |
| `rules/132300-mariadb_server.xml` | 132300 | 132314 | 15 | 0 |
| `rules/132400-lodarat.xml` | 132400 | 132401 | 2 | 0 |
| `rules/132500-defense_evasion.xml` | 132500 | 132502 | 3 | 0 |
| `rules/132600-admin_by_request_abr.xml` | 132600 | 132605 | 6 | 0 |
| `rules/132700-zeek.xml` | 132700 | 132733 | 32 | 0 |
| `rules/132800-koske.xml` | 132800 | 132805 | 6 | 0 |
| `rules/132900-gunra_ransomware.xml` | 132900 | 132904 | 5 | 0 |
| `rules/133000-maranhao_stealer.xml` | 133000 | 133006 | 7 | 0 |
| `rules/133100-snowflake_data_warehouse.xml` | 133100 | 133106 | 7 | 0 |
| `rules/133200-funklocker_ransomware.xml` | 133200 | 133209 | 10 | 0 |
| `rules/133300-aws_console_login_password_rotation.xml` | 133300 | 133301 | 2 | 0 |
| `rules/133400-cephalus_ransomware.xml` | 133400 | 133404 | 4 | 0 |
| `rules/133500-rhadamanthys_stealer.xml` | 133500 | 133509 | 10 | 0 |
| `rules/133600-open_policy_agent.xml` | 133600 | 133610 | 11 | 0 |
| `rules/133700-kubernetes_audit.xml` | 133700 | 133704 | 5 | 0 |
| `rules/133800-salat_stealer.xml` | 133800 | 133805 | 6 | 0 |
| `rules/133900-dns_tunneling_attacks.xml` | 133900 | 133907 | 8 | 0 |
| `rules/134000-greenblood_ransomware.xml` | 134000 | 134008 | 6 | 0 |
| `rules/134100-gemini_vulnerability_enrichment.xml` | 134100 | 134103 | 4 | 0 |
| `rules/134200-hashicorp_vault.xml` | 134200 | 134220 | 21 | 0 |
| `rules/134300-phishing_shuffle.xml` | 134300 | 134304 | 5 | 0 |
| `rules/134400-bqtlock_ransomware.xml` | 134400 | 134408 | 9 | 0 |
| `rules/134500-kubelinter.xml` | 134500 | 134508 | 9 | 0 |
| `rules/134600-kubernetes_attacks.xml` | 134600 | 134615 | 16 | 0 |
| `rules/134700-zeek_dns_spoofing.xml` | 134700 | 134704 | 5 | 0 |
| `rules/134800-mongodb_atlas.xml` | 134800 | 134810 | 11 | 0 |
| `rules/134900-shadow_it.xml` | 134900 | 134903 | 4 | 0 |
| `rules/135000-azure_stratus_red_team.xml` | 135000 | 135007 | 8 | 0 |
| `rules/135100-rogueplanet.xml` | 135100 | 135110 | 11 | 0 |
| `rules/135200-opencti_correlation.xml` | 135200 | 135204 | 5 | 0 |
| `rules/135300-linux_privilege_escalation.xml` | 135300 | 135316 | 17 | 0 |
| `rules/135400-end_of_life_software.xml` | 135400 | 135403 | 4 | 0 |
| `rules/135500-suid_sgid_binaries.xml` | 135500 | 135502 | 3 | 0 |
| `rules/135600-langflow_cve_2026_33017.xml` | 135600 | 135605 | 6 | 0 |
| `rules/135700-aws_access_key_compromise.xml` | 135700 | 135705 | 6 | 0 |
| `rules/135800-defender_asr.xml` | 135800 | 135806 | 7 | 0 |
| `rules/135900-coraza_waf.xml` | 135900 | 135908 | 9 | 0 |
| `rules/136000-windows_privilege_escalation.xml` | 136000 | 136005 | 6 | 0 |
| `rules/136100-kyverno.xml` | 136100 | 136115 | 16 | 0 |
| `rules/136200-ebpf_attacks.xml` | 136200 | 136206 | 7 | 0 |
| `rules/136300-revstealer.xml` | 136300 | 136320 | 21 | 0 |
| `rules/136400-php2shell.xml` | 136400 | 136405 | 6 | 0 |
| `rules/136500-air_gapped.xml` | 136500 | 136504 | 5 | 0 |
| `rules/136600-apt_repository_tampering.xml` | 136600 | 136606 | 7 | 0 |
| `rules/136700-linux_impact.xml` | 136700 | 136715 | 16 | 0 |
| `rules/136800-gentlemen_n0n_extortion.xml` | 136800 | 136819 | 19 | 0 |
| `rules/136900-android_syslog.xml` | 136900 | 136900 | 1 | 0 |
| `rules/137000-root_actions_auditd.xml` | 137000 | 137001 | 2 | 0 |
| `rules/137100-windows_folder_access.xml` | 137100 | 137101 | 2 | 0 |
| `rules/137200-metasploit.xml` | 137200 | 137201 | 2 | 0 |
| `rules/137300-gke_audit_logs.xml` | 137300 | 137302 | 3 | 0 |
| `rules/137400-log4shell.xml` | 137400 | 137401 | 2 | 0 |
| `rules/137500-pwnkit.xml` | 137500 | 137501 | 2 | 0 |
| `rules/137600-spring4shell.xml` | 137600 | 137601 | 2 | 0 |
| `rules/137700-sysjoker.xml` | 137700 | 137724 | 23 | 0 |
| `rules/137800-caldera_emulation.xml` | 137800 | 137800 | 1 | 0 |
| `rules/137900-fin7_jssloader_xll.xml` | 137900 | 137907 | 8 | 0 |
| `rules/138000-cobalt_strike.xml` | 138000 | 138002 | 3 | 0 |
| `rules/138100-follina.xml` | 138100 | 138101 | 2 | 0 |
| `rules/138200-process_injection.xml` | 138200 | 138202 | 3 | 0 |
| `rules/138300-bpfdoor.xml` | 138300 | 138300 | 1 | 0 |
| `rules/138400-dirty_pipe.xml` | 138400 | 138400 | 1 | 0 |
| `rules/138500-black_basta.xml` | 138500 | 138502 | 3 | 0 |
| `rules/138600-screensaver_persistence.xml` | 138600 | 138601 | 2 | 0 |
| `rules/138700-linux_crypto_miners.xml` | 138700 | 138703 | 3 | 0 |
| `rules/138800-panchan_botnet.xml` | 138800 | 138805 | 6 | 0 |
| `rules/138900-rapperbot_botnet.xml` | 138900 | 138904 | 5 | 0 |
| `rules/139000-remcos_rat.xml` | 139000 | 139002 | 3 | 0 |
| `rules/139100-teler_web_attacks.xml` | 139100 | 139102 | 3 | 0 |
| `rules/139200-suricata_network_response.xml` | 139200 | 139201 | 2 | 0 |
| `rules/139300-raspberry_robin.xml` | 139300 | 139304 | 5 | 0 |
| `rules/139400-chaos_malware.xml` | 139400 | 139403 | 4 | 0 |
| `rules/139500-strrat.xml` | 139500 | 139505 | 6 | 0 |
| `rules/139600-text4shell.xml` | 139600 | 139600 | 1 | 0 |
| `rules/139700-web_shells.xml` | 139700 | 139707 | 8 | 0 |
| `rules/139800-ad_attacks_part1.xml` | 139800 | 139801 | 2 | 0 |
| `rules/139900-openvpn_geoip.xml` | 139900 | 139901 | 2 | 0 |
| `rules/140000-ad_attacks_part2.xml` | 140000 | 140001 | 2 | 0 |
| `rules/140100-aws_stratus_red_team.xml` | 140100 | 140104 | 5 | 0 |
| `rules/140200-redline_stealer.xml` | 140200 | 140203 | 4 | 0 |
| `rules/140300-linux_persistence.xml` | 140300 | 140310 | 11 | 0 |
| `rules/140400-vidar_stealer.xml` | 140400 | 140402 | 3 | 0 |
| `rules/140500-cacti_cve_2022_46169.xml` | 140500 | 140501 | 2 | 0 |
| `rules/140600-blackcat_ransomware.xml` | 140600 | 140602 | 3 | 0 |
| `rules/140700-venom_rat.xml` | 140700 | 140703 | 4 | 0 |
| `rules/140800-sliver_c2.xml` | 140800 | 140802 | 3 | 0 |
| `rules/140900-windows_lnk_files.xml` | 140900 | 140904 | 5 | 0 |
| `rules/141000-meshagent.xml` | 141000 | 141005 | 6 | 0 |
| `rules/141100-pan_scan.xml` | 141100 | 141100 | 1 | 0 |
| `rules/141200-vmware_esxi.xml` | 141200 | 141219 | 20 | 0 |
| `rules/141300-suricata_dhcp_starvation.xml` | 141300 | 141300 | 1 | 0 |
| `rules/141400-sfx_archives.xml` | 141400 | 141406 | 7 | 0 |
| `rules/141500-limerat.xml` | 141500 | 141504 | 5 | 0 |
| `rules/141600-sharphound.xml` | 141600 | 141604 | 5 | 0 |
| `rules/141700-gcp_stratus_red_team.xml` | 141700 | 141704 | 5 | 0 |
| `rules/141800-crosslock_ransomware.xml` | 141800 | 141805 | 6 | 0 |
| `rules/141900-darkwatchman_rat.xml` | 141900 | 141905 | 6 | 0 |
| `rules/142000-njrat.xml` | 142000 | 142007 | 8 | 0 |
| `rules/142100-amadey.xml` | 142100 | 142104 | 5 | 0 |
| `rules/142200-gcp_cspm.xml` | 142200 | 142201 | 2 | 0 |
| `rules/142300-windows_credential_access.xml` | 142300 | 142303 | 4 | 0 |
| `rules/142400-azure_cspm.xml` | 142400 | 142405 | 6 | 0 |
| `rules/142500-cisco_secure_endpoint_api.xml` | 142500 | 142504 | 5 | 0 |
| `rules/142600-snyk_containers.xml` | 142600 | 142604 | 5 | 0 |
| `rules/142700-linux_usb_drives.xml` | 142700 | 142702 | 2 | 0 |
| `rules/142800-aws_ecr_vulnerabilities.xml` | 142800 | 142803 | 4 | 0 |
| `rules/142900-meduza_stealer.xml` | 142900 | 142904 | 5 | 0 |
| `rules/143000-macos_usb_drives.xml` | 143000 | 143005 | 4 | 0 |
| `rules/143100-asyncrat.xml` | 143100 | 143101 | 2 | 0 |
| `rules/143200-sentinelone_api.xml` | 143200 | 143204 | 5 | 0 |
| `rules/143300-aws_managed_ad.xml` | 143300 | 143304 | 5 | 0 |
| `rules/143400-phobos_ransomware.xml` | 143400 | 143401 | 2 | 0 |
| `rules/143500-postgresql.xml` | 143500 | 143506 | 7 | 0 |
| `rules/143600-kuiper_ransomware.xml` | 143600 | 143608 | 9 | 0 |
| `rules/143700-mimecast.xml` | 143700 | 143715 | 16 | 0 |
| `rules/143800-inventory_threats.xml` | 143800 | 143805 | 6 | 0 |
| `rules/143900-xz_utils_cve_2024_3094.xml` | 143900 | 143900 | 1 | 0 |
| `rules/144000-chavecloak.xml` | 144000 | 144004 | 5 | 0 |
| `rules/144100-linux_credential_access.xml` | 144100 | 144105 | 6 | 0 |
| `rules/144200-mongodb.xml` | 144200 | 144211 | 12 | 0 |
| `rules/144300-grype_containers.xml` | 144300 | 144306 | 7 | 0 |
| `rules/144400-imperva_waf.xml` | 144400 | 144409 | 10 | 0 |
| `rules/144500-daolpu_stealer.xml` | 144500 | 144502 | 3 | 0 |
| `rules/144600-purehvnc.xml` | 144600 | 144606 | 7 | 0 |
| `rules/144700-mint_stealer.xml` | 144700 | 144703 | 4 | 0 |
| `rules/144800-latrodectus.xml` | 144800 | 144803 | 4 | 0 |
| `rules/144900-windows_ransomware_protection.xml` | 144900 | 144913 | 14 | 0 |
| `rules/145000-lumma_stealer.xml` | 145000 | 145002 | 3 | 0 |
| `rules/145100-urlhaus.xml` | 145100 | 145100 | 1 | 0 |
| `rules/145300-powershell_exploitation.xml` | 145300 | 145304 | 5 | 0 |
| `rules/145400-apos.xml` | 145400 | 145405 | 6 | 0 |
| `rules/145500-byovd_drivers.xml` | 145500 | 145508 | 9 | 0 |
| `rules/145600-cilium_hubble.xml` | 145600 | 145617 | 18 | 0 |
| `rules/145700-nemesiis_iis.xml` | 145700 | 145715 | 16 | 0 |
| `rules/150000-zeek_sensor.xml` | 150000 | 150142 | 103 | 0 |
| `rules/150200-zeek_ics.xml` | 150200 | 150256 | 44 | 0 |
| `rules/152140-cisco_asa_vpn_web_server.xml` | 152140 | 152147 | 8 | 0 |
| `rules/152150-smb_gmac_mitigations.xml` | 152150 | 152155 | 6 | 0 |
| `rules/152160-synkloader_azcopy.xml` | 152160 | 152179 | 20 | 0 |
| `rules/200001-windows_chainsaw_rules.xml` | 200001 | 200008 | 8 | 0 |
| `rules/200050-chainsaw_sigma_rules.xml` | 200050 | 200056 | 7 | 0 |
| `rules/200070-sysmon_reload.xml` | 200070 | 200070 | 1 | 0 |
| `rules/200100-yara_rules.xml` | 200100 | 200103 | 4 | 0 |
| `rules/200110-auditd.xml` | 200110 | 200186 | 64 | 0 |
| `rules/200200-osquery.xml` | 200221 | 200288 | 52 | 0 |
| `rules/200300-packetbeat_rules.xml` | 200300 | 200312 | 7 | 0 |
| `rules/200360-docker_falco_rules.xml` | 200360 | 200360 | 1 | 0 |
| `rules/200400-nmap-scan_rules.xml` | 200400 | 200400 | 1 | 0 |
| `rules/200450-f-secure-epp_rules.xml` | 200450 | 200454 | 5 | 0 |
| `rules/200460-opensense.xml` | 200460 | 200462 | 3 | 0 |
| `rules/200500-sap.xml` | 200500 | 200501 | 2 | 0 |
| `rules/200700-sophos.xml` | 200700 | 200706 | 7 | 0 |
| `rules/200800-trendmicro.xml` | 200800 | 200804 | 5 | 0 |
| `rules/200850-crowdstrike.xml` | 200850 | 200853 | 4 | 0 |
| `rules/200900-wazuh_inventory.xml` | 200900 | 200900 | 1 | 0 |
| `rules/200910-wazuh_sca.xml` | 200910 | 200910 | 1 | 0 |
| `rules/200920-dnstwist.xml` | 200920 | 200921 | 2 | 0 |
| `rules/200940-mimecast.xml` | 200940 | 200940 | 1 | 0 |
| `rules/200960-dfir_iris.xml` | 200960 | 200960 | 1 | 0 |
| `rules/200970-phishing.xml` | 200970 | 200970 | 1 | 0 |
| `rules/200980-socfortress.xml` | 200980 | 200986 | 7 | 0 |
| `rules/200990-healthcheck.xml` | 200990 | 200996 | 7 | 0 |
| `rules/201000-pentest-tools.xml` | 201000 | 201000 | 1 | 0 |
| `rules/201010-ad_inventory.xml` | 201010 | 201011 | 2 | 0 |
| `rules/201015-software.xml` | 201015 | 201015 | 1 | 0 |
| `rules/210000-agentic_ai_suricata.xml` | 210000 | 210002 | 3 | 0 |
| `rules/210100-agentic_ai_aws.xml` | 210100 | 210111 | 8 | 0 |
| `rules/210200-agentic_ai_yara.xml` | 210200 | 210201 | 2 | 0 |
| `rules/211000-agentic_ai_windows.xml` | 211000 | 211234 | 235 | 0 |
| `rules/212000-agentic_ai_linux.xml` | 212000 | 212343 | 344 | 0 |
| `rules/213000-agentic_ai_web.xml` | 213000 | 213085 | 86 | 0 |
| `rules/220000-unifi.xml` | 220000 | 220004 | 5 | 0 |
| `rules/220100-mikrotik.xml` | 220100 | 220106 | 7 | 0 |
| `rules/220200-watchguard.xml` | 220200 | 220207 | 8 | 0 |
| `rules/220400-cisco_catalyst_1200.xml` | 220400 | 220455 | 56 | 0 |
| `rules/220500-aruba_clearpass.xml` | 220500 | 220505 | 6 | 0 |
| `rules/220600-qnap.xml` | 220600 | 220618 | 19 | 0 |
| `rules/220700-filezilla.xml` | 220700 | 220708 | 9 | 0 |
| `rules/220800-onepassword.xml` | 220800 | 220837 | 38 | 0 |
| `rules/220900-atlassian.xml` | 220900 | 220922 | 23 | 0 |
| `rules/221000-proxmox.xml` | 221000 | 221039 | 40 | 0 |
| `rules/221100-cowrie.xml` | 221100 | 221104 | 5 | 0 |
| `rules/221200-dirty_frag.xml` | 221200 | 221208 | 9 | 0 |
| `rules/221300-copy_fail.xml` | 221300 | 221307 | 8 | 0 |
| `rules/230000-haproxy.xml` | 230000 | 230025 | 23 | 0 |
| `rules/230100-keepalived.xml` | 230100 | 230110 | 11 | 0 |
| `rules/230200-matrix.xml` | 230200 | 230212 | 13 | 0 |
| `rules/230300-gophish.xml` | 230300 | 230321 | 14 | 0 |
| `rules/230400-nagios.xml` | 230400 | 230490 | 18 | 0 |
| `rules/230500-opensearch_audit.xml` | 230500 | 230513 | 14 | 0 |
| `rules/230600-graylog.xml` | 230600 | 230605 | 6 | 0 |
| `rules/231000-remote_access_tools.xml` | 231001 | 231064 | 32 | 0 |
| `rules/231100-veeam.xml` | 231100 | 231125 | 26 | 0 |
| `rules/231200-netapp_ontap.xml` | 231200 | 231223 | 13 | 0 |
| `rules/231300-nutanix.xml` | 231300 | 231306 | 7 | 0 |
| `rules/231400-idrac.xml` | 231400 | 231408 | 9 | 0 |
| `rules/231500-ilo.xml` | 231500 | 231508 | 9 | 0 |
| `rules/231600-okta.xml` | 231600 | 231624 | 18 | 0 |
| `rules/231700-duo.xml` | 231700 | 231716 | 13 | 0 |
| `rules/231800-cisco_umbrella.xml` | 231800 | 231812 | 8 | 0 |
| `rules/231900-gravityzone.xml` | 231900 | 231909 | 10 | 0 |
| `rules/232000-sentinelone.xml` | 232000 | 232062 | 36 | 0 |
| `rules/232100-zscaler.xml` | 232100 | 232137 | 22 | 0 |
| `rules/232200-tomcat.xml` | 232200 | 232224 | 14 | 0 |
| `rules/232300-carbon_black_cloud.xml` | 232300 | 232329 | 19 | 0 |
| `rules/232400-cortex_xdr.xml` | 232400 | 232451 | 23 | 0 |
| `rules/232500-malwarebytes.xml` | 232500 | 232529 | 13 | 0 |
| `rules/232600-kaspersky_ksc.xml` | 232600 | 232630 | 14 | 0 |
| `rules/232700-netskope.xml` | 232700 | 232741 | 27 | 0 |
| `rules/232800-onelogin.xml` | 232800 | 232839 | 23 | 0 |
| `rules/232900-jumpcloud.xml` | 232900 | 232939 | 15 | 0 |
| `rules/233000-keycloak.xml` | 233000 | 233039 | 24 | 0 |
| `rules/233100-authentik.xml` | 233100 | 233139 | 17 | 0 |
| `rules/233200-cyberark.xml` | 233200 | 233232 | 19 | 0 |
| `rules/233300-teleport.xml` | 233300 | 233339 | 19 | 0 |
| `rules/233400-adfs.xml` | 233400 | 233429 | 13 | 0 |
| `rules/233500-jamf.xml` | 233500 | 233539 | 30 | 0 |
| `rules/233600-prtg.xml` | 233600 | 233619 | 9 | 0 |
| `rules/233700-infoblox.xml` | 233700 | 233733 | 22 | 0 |
| `rules/233800-zoom.xml` | 233800 | 233829 | 13 | 0 |
| `rules/233900-dropbox.xml` | 233900 | 233939 | 19 | 0 |
| `rules/234000-keeper.xml` | 234000 | 234039 | 18 | 0 |
| `rules/234100-slack.xml` | 234100 | 234139 | 16 | 0 |
| `rules/234200-salesforce.xml` | 234200 | 234229 | 15 | 0 |
| `rules/234300-box.xml` | 234300 | 234339 | 20 | 0 |
| `rules/234400-bitwarden.xml` | 234400 | 234439 | 18 | 0 |
| `rules/234500-lastpass.xml` | 234500 | 234529 | 13 | 0 |
| `rules/234600-traefik.xml` | 234600 | 234625 | 11 | 0 |
| `rules/234700-caddy.xml` | 234700 | 234725 | 11 | 0 |
| `rules/234800-akamai.xml` | 234800 | 234819 | 7 | 0 |
| `rules/234900-rspamd.xml` | 234900 | 234919 | 10 | 0 |
| `rules/235000-spamassassin.xml` | 235000 | 235014 | 6 | 0 |
| `rules/235100-crowdsec.xml` | 235100 | 235119 | 8 | 0 |
| `rules/235200-fail2ban.xml` | 235200 | 235219 | 10 | 0 |
| `rules/235300-iis_aspnet_attacks.xml` | 235300 | 235370 | 31 | 0 |
| `rules/300001-win_sigma_rules_builtin.xml` | 300001 | 300007 | 7 | 0 |
| `rules/300100-cisco_secure_endpoint.xml` | 300100 | 300102 | 3 | 0 |
| `rules/400200-open-audit.xml` | 400201 | 400225 | 24 | 0 |
| `rules/500010-manager_logs.xml` | 500010 | 500010 | 1 | 0 |
| `rules/600000-active_response.xml` | 600000 | 600002 | 3 | 0 |
| `rules/700000-tetragon.xml` | 700001 | 700341 | 295 | 0 |
| `rules/700400-pingcastle.xml` | 700400 | 700420 | 16 | 0 |
| `rules/701001-mongobleed.xml` | 701001 | 701011 | 4 | 0 |
| `rules/800000-malware.xml` | 800001 | 800210 | 38 | 0 |
| `rules/800114-socfortress_added.xml` | 800114 | 800115 | 2 | 0 |
| `rules/800750-pulse_agent_rules.xml` | 800750 | 800760 | 11 | 0 |
| `rules/900000-cyber_defence_rules.xml` | 96600 | 999956 | 453 | 2 |
| `rules/999000-hive_indicators.xml` | 999000 | 999070 | 31 | 0 |
| `rules/local_rules.xml` | 100200 | 100417 | 32 | 0 |
| `rules/sysmon_sensor_health_rules.xml` | 200600 | 200666 | 25 | 0 |

**Totals:** 316 rule files, 5077 rules, 5 overrides of built-in rules.

### Decoder Files

- `decoders/00-fail2ban_decoders.xml`
- `decoders/00-imperva_waf_decoders.xml`
- `decoders/00-jamf_pro_decoders.xml`
- `decoders/00-keycloak_decoders.xml`
- `decoders/00-rspamd_decoders.xml`
- `decoders/00-unifi_decoders.xml`
- `decoders/0026-infoblox_decoders.xml`
- `decoders/android_syslog_decoders.xml`
- `decoders/aws_managed_ad_decoders.xml`
- `decoders/CEF_decoders.xml`
- `decoders/CIsco-Meraki.xml`
- `decoders/cef_raw_decoders.xml`
- `decoders/Forcepoint.xml`
- `decoders/grype_containers_decoders.xml`
- `decoders/Microsoft_Purview.xml`
- `decoders/mimecast_decoders.xml`
- `decoders/nemesiis_iis_decoders.xml`
- `decoders/openvpn_geoip_decoders.xml`
- `decoders/postgresql_decoders.xml`
- `decoders/Proofpoint.xml`
- `decoders/apt_repository_tampering_decoders.xml`
- `decoders/aruba_clearpass_decoders.xml`
- `decoders/atlassian_decoders.xml`
- `decoders/auditd_decoders.xml`
- `decoders/cisco-ise-decoders.xml`
- `decoders/cisco_catalyst_1200_decoders.xml`
- `decoders/custom_azure.xml`
- `decoders/decoder-linux-sysmon.xml`
- `decoders/decoder-manager-logs.xml`
- `decoders/decoder-synology.xml`
- `decoders/dependency_track_decoders.xml`
- `decoders/dns_tunneling_attacks_decoders.xml`
- `decoders/filezilla_decoders.xml`
- `decoders/fortigate-descoders.xml`
- `decoders/frigidstealer_decoders.xml`
- `decoders/gophish_decoders.xml`
- `decoders/graylog_decoders.xml`
- `decoders/haproxy_decoders.xml`
- `decoders/hashicorp_vault_decoders.xml`
- `decoders/idrac_decoders.xml`
- `decoders/ilo_decoders.xml`
- `decoders/keepalived_decoders.xml`
- `decoders/keeper_decoders.xml`
- `decoders/langflow_cve_2026_33017_decoders.xml`
- `decoders/local_decoder.xml`
- `decoders/lynx_ransomware_decoders.xml`
- `decoders/mariadb_server_decoders.xml`
- `decoders/meraki_decoders.xml`
- `decoders/mikrotik_decoders.xml`
- `decoders/mongodb-mongobleed-decoders.xml`
- `decoders/nagios_decoders.xml`
- `decoders/naxsi-opnsense_decoders.xml`
- `decoders/netapp_ontap_decoders.xml`
- `decoders/nextcloud_decoders.xml`
- `decoders/nutanix_decoders.xml`
- `decoders/onepassword_decoders.xml`
- `decoders/pfsense-decoders.xml`
- `decoders/proxmox_decoders.xml`
- `decoders/prtg_decoders.xml`
- `decoders/pulse_agent_decoders.xml`
- `decoders/qnap_decoders.xml`
- `decoders/kaspersky_ksc_decoders.xml`
- `decoders/rapid_scada_decoders.xml`
- `decoders/remote_access_tools_decoders.xml`
- `decoders/rogueplanet_decoders.xml`
- `decoders/sentinelone_decoders.xml`
- `decoders/spamassassin_decoders.xml`
- `decoders/suid_sgid_binaries_decoders.xml`
- `decoders/tomcat_decoders.xml`
- `decoders/trivy_container_images_decoders.xml`
- `decoders/tuwunel_decoders.xml`
- `decoders/vmware_esxi_decoders.xml`
- `decoders/watchguard_decoders.xml`
- `decoders/web_shells_decoders.xml`
- `decoders/windows_lnk_files_decoders.xml`
- `decoders/yara_decoders.xml`
- `decoders/zz_json_catchall_decoders.xml`

### CDB Lists

- `lists/amazon/aws-eventnames` (347 entries)
- `lists/amazon/aws-sources` (1 entries)
- `lists/audit-keys` (9 entries)
- `lists/bash_profile` (9 entries)
- `lists/blacklist-alienvault` (1 entries)
- `lists/cloudflare` (15 entries)
- `lists/common-ports` (32 entries)
- `lists/doge-big-balls-ransomware` (2 entries)
- `lists/hive/hive-3xk-ranges` (159 entries)
- `lists/hive/hive-attacker-ips` (34 entries)
- `lists/hive/hive-hassh` (2 entries)
- `lists/hive/hive-malware-sha256` (4 entries)
- `lists/hive/hive-payload-hosts` (12 entries)
- `lists/hive/hive-tollfraud-numbers` (19 entries)
- `lists/kernel_control_commands` (3 entries)
- `lists/known-scanners` (31667 entries)
- `lists/lynx-malware-hashes` (1 entries)
- `lists/malicious-drivers` (319 entries)
- `lists/malicious-ioc/malicious-domains` (207 entries)
- `lists/malicious-ioc/malicious-ip` (214 entries)
- `lists/malicious-ioc/malware-hashes` (282 entries)
- `lists/malicious-powershell` (20 entries)
- `lists/revstealer-domains` (5 entries)
- `lists/revstealer-polygon-rpc` (12 entries)
- `lists/security-eventchannel` (160 entries)
- `lists/vulnerable-drivers` (1918 entries)

Seed lists, installed only when missing (see [Deployment](#deployment)):

- `seed-lists/Allowed_dnsresolvers`
- `seed-lists/approved-transfer-media`
- `seed-lists/aws-allowlist-enforced-accounts`
- `seed-lists/aws_service_identities`
- `seed-lists/false-positive-hashes`
- `seed-lists/phishing_domains`
- `seed-lists/phishing_ips`
- `seed-lists/phishing_md5s`
- `seed-lists/phishing_urls`
- `seed-lists/protected-services`
- `seed-lists/trusted-ips`
- `seed-lists/trusted_aws_ips`
- `seed-lists/usb-controlled-hosts`
- `seed-lists/zeek-dns-monitored-networks`

### Other Files

| File | Purpose |
|---|---|
| `deploy.sh` | Installs the ruleset on the Wazuh manager, tests it and rolls back on failure |
| `retired.txt` | Manager paths of superseded files that `deploy.sh` removes |
| `tools/check-duplicates.py` | Duplicate and load-order check to run before committing |
| `tools/compare-upstream.py` | Compares an upstream ruleset such as SOCFortress with this one, matching rules by content |
| `tools/declare-lists.sh` | Adds missing CDB list declarations to `ossec.conf`; run on every node |
| `tools/hive-parents.py` | Builds and checks the Hive rules' parent lists so they never lower severity or hide events from correlations |
| `tools/test-hive-rules.py` | Regression tests for the Hive rules, for a test manager |
| `tools/lint-rules.py` | Finds rules that load but can never fire (a frequency rule counting a level-0 rule; a Sysmon process rule that does not name the stock level 0 rules which take some process events first; a Sysmon DNS rule that does not name 61644; a technique rule for a Sysmon rule name that sysmon-modular never writes; a Windows rule with no parent) or that the manager rejects (PCRE syntax without `type="pcre2"`) |
| `tools/sysmon-modular-names.py` | Lists every rule name any revision of sysmon-modular has given each Sysmon event, from a clone of that repository; writes `tests/sysmon-modular-rule-names.txt` |
| `tests/sysmon-modular-rule-names.txt` | The rule names the technique rules may match, by event ID; read by `tools/lint-rules.py` |
| `tools/test-zeek-rules.py` | Replays the sample Zeek records through a test manager's logtest and checks the rule each raises |
| `tests/manager-test.sh` | Loads the ruleset on a throwaway Wazuh manager in Docker and runs the configuration test, the duplicate check against Wazuh's own rules and the sample records |
| `tests/zeek-samples.jsonl` | Sample records from the Zeek sensors' end-to-end test, each with the rule it must raise |
| `tests/pulse-decoy-samples.jsonl` | Sample events from a Pulse Decoy sensor run, each with the rule it must raise |
| `tests/cisco-asa-samples.jsonl` | Sample Cisco ASA and FTD syslog messages in Cisco's documented formats, each with the rule it must raise |
| `.github/workflows/ci.yml` | Runs the checks above on every push and pull request |
| `seed-lists/` | Allowlists and feed-filled lists that `deploy.sh` installs only when missing |
| `SOCFORTRESS_SYNC.md` | Comparison with the SOCFortress ruleset on 2026-12-01: what was imported, changed and fixed, and how it was tested |
| `WAZUH_BLOG_COVERAGE.md` | Review of every Wazuh blog article that contains rules (2016 to December 2026) against this ruleset |
| `LICENSE` | MIT licence for UK Cyber Defence's own content; see [Licence](#licence) for the parts it does not cover |
| `COMMUNITY_RULES.md` | GitHub search of 2026-12-04: community rules imported, corrected and rejected, and how they were tested |
| `licenses/` | Licences of the community and third-party sources imported into this ruleset |
| `RULE_ID_COLLISIONS.md` | Result of the last duplicate check and the record of the 2026-11-30 clean-up |
| `CLIENT_APPLICATIONS.md` | Rules for applications common in client estates, written on 2026-12-05: coverage, client-side settings, confidence and testing |
| `tools/collectors/okta_system_log.py` | Collects the Okta System Log into a JSON file for the agent |
| `tools/collectors/netskope_events.py` | Collects Netskope alerts and events from the REST API v2 data export iterators into a JSON file for the agent |
| `tools/collectors/onelogin_events.py` | Collects OneLogin events into a JSON file for the agent |
| `tools/collectors/jumpcloud_events.py` | Collects JumpCloud Directory Insights events into a JSON file for the agent |
| `tools/collectors/authentik_events.py` | Collects authentik events into a JSON file for the agent |
| `tools/collectors/zoom_reports.py` | Collects Zoom sign-in activity and admin operation logs into a JSON file for the agent |
| `tools/collectors/dropbox_team_events.py` | Collects the Dropbox team activity log into a JSON file for the agent |
| `tools/collectors/slack_audit_logs.py` | Collects the Slack Enterprise Grid audit log into a JSON file for the agent |
| `tools/collectors/salesforce_audit.py` | Collects Salesforce login history and the setup audit trail into a JSON file for the agent |
| `tools/collectors/box_admin_events.py` | Collects Box enterprise (admin log) events into a JSON file for the agent |
| `tools/collectors/bitwarden_events.py` | Collects Bitwarden organisation events into a JSON file for the agent |
| `tools/collectors/lastpass_events.py` | Collects LastPass Business event reports into a JSON file for the agent |
| `tools/collectors/akamai_siem.py` | Collects Akamai web application firewall events from the SIEM API into a JSON file for the agent |
| `ESTATE_RULES.md` | Rules for UK Cyber Defence's own estate, written on 2026-12-05: coverage, host logging settings and testing |
| `FAULT_FIXES.md` | Faults fixed on 2026-12-05 that had stopped rules firing, the alerting changes to expect, and how they were tested |

## Contributing

Contributions are welcome. To add or improve rules:

1. Fork this repository.
2. Create a feature branch (`git checkout -b my-new-rules`).
3. Add or modify rule files following the existing naming and ID conventions.
4. Ensure every rule includes a `<description>`, appropriate `<group>` tags, and MITRE ATT&CK `<id>` mappings where applicable.
5. Test your rules before submitting: `tests/manager-test.sh` loads the whole ruleset on a throwaway Wazuh manager in Docker, or run `wazuh-analysisd -t` on a test manager of your own.
6. Open a pull request with a clear description of the changes.

### Rule ID Ranges

Each rule file should use its own ID range. Before adding a file, check the inventory below, choose an unused range and add the file to the inventory. Rules that apply to a single customer belong in the private repository, not here.

A rule for Sysmon process creation (event 1) must name five parents: `<if_sid>61603, 92025, 92028, 92042, 92069</if_sid>`. The last four are stock level 0 rules for `reg.exe`, PowerShell running a script, `netsh` and any process started by `WmiPrvSE.exe`. Wazuh tries level 0 rules first, so a rule that names only 61603 never sees those events. `tools/lint-rules.py` reports a rule that leaves them out. [`FAULT_FIXES.md`](FAULT_FIXES.md) has the background.

A rule that matches a Sysmon rule name (`win.eventdata.ruleName`) fires only on endpoints whose Sysmon configuration writes that name. The technique files hold only names that a revision of sysmon-modular has written for that event type; `tools/lint-rules.py` reports any other. Where the event's own fields can make the detection (command line, image, registry key), read those instead, so the rule works with any configuration.

A rule for a Sysmon DNS query (event 22) must name two parents: `<if_sid>61650, 61644</if_sid>`. `rules/109100-win_sysmon_new_events.xml` overwrites stock rule 61644 to record event 22, and an overwritten rule keeps its place ahead of 61650, so every DNS query goes to 61644. A rule beneath 61650 alone never sees one on a manager with this ruleset; 61650 is kept in the list so that the rule still works where that file is not loaded. `tools/lint-rules.py` reports a rule that leaves 61644 out.

A rule that reads a `win.*` field must name a parent. A Windows event enters the rule tree at stock rule 60000 and is offered only to that rule's descendants, so a rule with no parent never sees one.

Before committing, run the duplicate check against both repositories. It must report no duplicates:

```bash
python3 tools/check-duplicates.py . ../wazuh-private
```

IDs 110500 to 110599 are reserved for the Pulse Decoy honeypot sensor rules (110500 to 110560 in use). IDs 130000 to 136799 and 136900 to 145799 are used by the Wazuh blog files, 100 per article (145200 to 145299 is unused); 136800 to 136899 hold the extortion-group rules published with our Insights article of 22 December 2026, which were first issued under those numbers; 145800 to 149999 are free for future blog articles. 150000 to 150999 are reserved for the UK Cyber Defence Zeek sensor rules (150000 to 150142 and 150200 to 150256 in use), except 150100 to 150103 and 150150, which belong to Wazuh's own FireEye rules (`0780-fireeye_rules.xml`) and must never be reused. IDs 152000 to 152999 are for rules published with UK Cyber Defence's Insights articles on cyber-defence.io, 10 per article (152140 to 152149 hold the Cisco ASA and FTD rules for CVE-2026-131524, 152150 to 152159 the Windows SMB rules for CVE-2026-126983, 152160 to 152179 the SynkLoader and AzCopy rules). IDs 210000 to 219999 are reserved for the SOCFortress Agentic AI Attacks files and 220000 to 229999 for community imports, 100 per technology (221400 onwards are free). IDs 230000 to 230999 are for rules about UK Cyber Defence's own estate (230700 onwards are free) and 231000 to 239999 for applications common in client estates (235400 onwards are free), 100 per technology, 200600 to 200699 for Sysmon sensor health, and 101400 to 101458 hold the renumbered SOCFortress PowerShell script-block rules.

Wazuh reads rule files in name order, and a rule can only name a parent that has already loaded. When an event matches a rule, Wazuh tries that rule's children with the level-0 children first, then the others from the highest level down; load order only decides between children of the same level. A new rule can therefore take events from an existing rule in any file if its level is higher, and from a rule in a later file if the levels are equal. A frequency rule (`if_matched_sid`) never fires over a level-0 rule, because Wazuh does not record an event whose final rule is level 0; give the counted rule level 1, which is still below the alert threshold. New parent decoders load after the stock decoders but can take lines from this repository's decoders whose file names sort later, so a prematch must be specific to its product. Before adding rules, test them against every existing rule that shares a parent, as described in [`SOCFORTRESS_SYNC.md`](SOCFORTRESS_SYNC.md#testing). In Wazuh's default regex syntax (OS_Regex) an unescaped `.` is a literal dot: use `\.+` or PCRE2 to mean any characters. Windows event channel fields under `win.eventdata` hold each backslash twice (`C:\\Windows\\System32`), while `win.system.message` holds it once; in PCRE2, separate path components with `\\+`, which matches either form. Inside analysisd fields have no `data.` prefix (that exists only in `alerts.json`), so write `win.eventdata.hashes`, not `data.win.eventdata.hashes`. To silence a stock rule for known-good activity, add a child rule rather than an `overwrite="yes"` copy: an overwrite keeps the stock parent but replaces all of the stock conditions. [`FAULT_FIXES.md`](FAULT_FIXES.md) records what each of these mistakes had broken. FIM rules that check a file's hash against a malware list belong in `100001-fim_malware_hash_checks.xml`, so they load before every path-based FIM rule. Decoder files from Wazuh's own directory and this repository are also loaded together in file-name order, so a decoder that must be tried before a stock one, or a child that needs a stock parent, takes a name that sorts in the right place (`00-` before everything, `0026-infoblox_decoders.xml` between the stock Apache and named decoders). Wazuh does not decode XML entities such as `&amp;` and `&lt;` in rule and decoder files; write `\x26` and `\x3c` in patterns instead. Rules cannot name a JSON key that shares a name with one of Wazuh's own fields, such as `status`, `action`, `user`, `srcip`, `url`, `protocol`, `id` or `data`, in any capitalisation; a collector that meets one adds a copy under another name. A correlation that counts events by group (`if_matched_group`) fires early on Windows events (in testing, a threshold of six fired on the fourth event and fifteen on the eighth), so correlations over Windows events count with `if_matched_sid`.

When a file replaces an older one, delete the older file in the same commit and add its manager path to `retired.txt`, so `deploy.sh` removes it from the manager. Leaving superseded copies deployed is how the duplicates removed on 2026-11-30 built up.

### Continuous integration

Every push and pull request is checked by GitHub Actions (`.github/workflows/ci.yml`), and the same checks run locally with Docker and Python 3:

```bash
python3 tools/check-duplicates.py .      # duplicate rules, decoders and list keys; parents that load later
python3 tools/lint-rules.py .            # rules that load but cannot fire, or that the manager rejects
tests/manager-test.sh                    # the ruleset on a real Wazuh 4.14.11 manager
```

`tests/manager-test.sh` starts a throwaway manager, installs the ruleset with `tools/declare-lists.sh` and `deploy.sh` exactly as on the production master, and fails if the manager's configuration test reports a warning or drops a rule or list, if a rule ID is also used by Wazuh's own ruleset (the manager keeps the stock rule and drops ours without an error), if the manager does not restart, or if a record in `tests/zeek-samples.jsonl`, `tests/pulse-decoy-samples.jsonl` or `tests/cisco-asa-samples.jsonl` no longer raises its rule. The samples are real records from the Zeek sensors' end-to-end test, one for each sensor rule that test exercises, sent through the manager's own logtest so that decoding, the dispatch on the log's location, the lists and the rule order are all exercised. A new rule that shadows an existing one, a changed parent or a broken pattern shows up as a sample raising a different rule.

`tools/lint-rules.py` lists six older frequency rules as known findings (100039, 117777, 117778, 117783, 701010 and 701011): each counts a level-0 rule, which the engine never counts, so none can fire. They are recorded so that the check guards new rules now; remove an entry from `KNOWN` in the script when its rule is fixed. It also lists three low-level process rules (145700, 890016 and 890018) that are left on the `sysmon_event1` group on purpose, and it leaves out `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml`, whose process record and broad technique names name only 61603 on purpose (the file's header explains why).

## Licence

UK Cyber Defence's own rules, decoders, lists, scripts and documentation in this repository are released under the [MIT licence](LICENSE), copyright 2026 UK Cyber Defence Ltd. Content that comes from other projects keeps its original licence and credits, and the MIT licence does not cover it:

- **Third-party rules.** The rules imported from [socfortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) are used under the MIT licence stated in that project's README, and the Agentic AI Attacks rules derive from [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections), also MIT licensed. The community rules listed in [`COMMUNITY_RULES.md`](COMMUNITY_RULES.md) are used under the MIT or BSD-3-Clause licences of their source repositories; the copyright notice and licence of each are in `licenses/`, and each imported file names its source in its header.
- **Changes to the stock Wazuh ruleset.** The rules marked `overwrite="yes"` (in `rules/109100-win_sysmon_new_events.xml` and `rules/900000-cyber_defence_rules.xml`) and the template header of `decoders/local_decoder.xml` modify parts of the Wazuh ruleset, copyright Wazuh, Inc. They remain under Wazuh's licence, the [GNU General Public License version 2](https://github.com/wazuh/wazuh/blob/main/LICENSE).
- **CEF and Maltrail.** `decoders/CEF_decoders.xml` and `rules/101340-maltrail.xml` derive from the Maltrail integration published by Wazuh, Inc. and keep its GPLv2 header and credit. They remain under the GNU General Public License version 2.
- **LOLDrivers.** `lists/vulnerable-drivers` and `lists/malicious-drivers` are built from the driver hash lists of [magicsword-io/LOLDrivers](https://github.com/magicsword-io/LOLDrivers), used under the Apache License 2.0 (`licenses/magicsword-io__LOLDrivers.txt`).
- **Wazuh blog rules.** The rules adapted from articles on the [Wazuh engineering blog](https://wazuh.com/blog/category/engineering/) (see [`WAZUH_BLOG_COVERAGE.md`](WAZUH_BLOG_COVERAGE.md)) are Wazuh, Inc.'s work, used here with credit to the article each one comes from.

## Author

**Peter Bassill** — [UK Cyber Defence](https://cyber-defence.io) ([peter@cyber-defence.io](mailto:peter@cyber-defence.io))

<!-- Badges -->
[brand-shield]: https://img.shields.io/badge/UK%20Cyber%20Defence-Detect%20%C2%B7%20Defend%20%C2%B7%20Disrupt-39b7c4
[site-shield]: https://img.shields.io/badge/Visit%20us-cyber--defence.io-39b7c4
[site-url]: https://cyber-defence.io
[stars-shield]: https://img.shields.io/github/stars/UK-Cyber-Defence/wazuh
[stars-url]: https://github.com/UK-Cyber-Defence/wazuh/stargazers
[forks-shield]: https://img.shields.io/github/forks/UK-Cyber-Defence/wazuh
[forks-url]: https://github.com/UK-Cyber-Defence/wazuh/network/members
[license-shield]: https://img.shields.io/github/license/UK-Cyber-Defence/wazuh
[license-url]: https://github.com/UK-Cyber-Defence/wazuh/blob/main/LICENSE
[commit-shield]: https://img.shields.io/github/last-commit/UK-Cyber-Defence/wazuh
[commit-url]: https://github.com/UK-Cyber-Defence/wazuh/commits/main
[ci-shield]: https://img.shields.io/github/actions/workflow/status/UK-Cyber-Defence/wazuh/ci.yml?branch=main&label=CI
[ci-url]: https://github.com/UK-Cyber-Defence/wazuh/actions/workflows/ci.yml
[wazuh-shield]: https://img.shields.io/badge/Wazuh-4.14-3595F9
[wazuh-url]: https://documentation.wazuh.com/4.14/
[matrix-shield]: https://img.shields.io/badge/Community-%23community%3Acomms.cyber--defence.io-000000?logo=matrix&logoColor=white
[matrix-url]: https://matrix.to/#/#community:comms.cyber-defence.io
[mitre-shield]: https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-C8102E
[mitre-url]: https://attack.mitre.org/
