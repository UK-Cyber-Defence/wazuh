# Wazuh Rules — UK Cyber Defence

Community-driven collection of custom [Wazuh](https://wazuh.com/) SIEM detection rules maintained by **UK Cyber Defence**.

## Overview

This repository provides production-ready Wazuh rule files that extend the default Wazuh ruleset with focused detection capabilities. Each rule file targets a specific threat domain and is mapped to the [MITRE ATT&CK](https://attack.mitre.org/) framework.

The `rules/`, `decoders/` and `lists/` folders mirror the production UK Cyber Defence Wazuh cluster. They were last synchronised from the live manager on **2026-11-30**. Rules scoped to individual customers (agent labels, host names, user accounts or addresses) are kept in a separate private repository and deployed alongside this one. In public comments, customer and host names appear as `[customer]`, `[host]`, `[account]` and `[address]`. A full inventory is in [Repository Contents](#repository-contents) below, and known rule ID collisions are tracked in [`RULE_ID_COLLISIONS.md`](RULE_ID_COLLISIONS.md).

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

`T1003` `T1003.001` `T1003.008` `T1005` `T1027.003` `T1039` `T1048` `T1048.001` `T1048.003` `T1052.001` `T1059` `T1059.002` `T1070.004` `T1071.004` `T1074.001` `T1083` `T1112` `T1113` `T1114.003` `T1115` `T1119` `T1132.001` `T1485` `T1530` `T1552.001` `T1555.001` `T1560.001` `T1562.001` `T1564.004` `T1567` `T1567.002`

## Deployment

`deploy.sh` installs this repository onto a Wazuh manager. Run it on the cluster **master** node only; the master replicates `etc/rules`, `etc/decoders` and `etc/lists` to the workers.

```bash
git clone https://github.com/UK-Cyber-Defence/wazuh.git
sudo ./wazuh/deploy.sh --dry-run     # show what would change
sudo ./wazuh/deploy.sh               # install, test and restart
```

The script:

1. Refuses to run unless it is root, Wazuh is installed, the node is not a cluster worker and the clone has no uncommitted changes (`--allow-dirty` overrides the last check).
2. Rejects symlinks, special files, unsafe file names and non-XML files in `rules/` or `decoders/`.
3. Backs up `etc/rules`, `etc/decoders` and `etc/lists` to `/var/ossec/backup/ruleset-deploy/` (root only, last 20 kept).
4. Installs only the files that have changed, atomically, as `wazuh:wazuh` mode `0660` (the Wazuh default, which keeps API and dashboard rule editing working).
5. Removes files it installed on a previous run that are no longer in the repository, and any file listed in `retired.txt`. It never removes files it did not install.
6. Runs `wazuh-analysisd -t`. On any error it rolls back to the backup and stops.
7. Restarts `wazuh-manager` and checks it is active, rolling back if it does not come back. Use `--no-restart` to skip this step.

Each run is logged with UTC timestamps to `/var/log/wazuh-ruleset-deploy.log`, and a lock stops two deployments overlapping.

When the private client rules are deployed as well, deploy this repository first without a restart, then the private one, so the manager restarts once with the complete rule set:

```bash
sudo ./wazuh/deploy.sh --no-restart
sudo ./wazuh-private/deploy.sh
```

CDB lists are referenced from `ossec.conf` by path (for example `etc/lists/known-scanners`). The compiled `.cdb` files are built by `wazuh-analysisd` when the manager restarts, so they are deliberately not kept in this repository.

## Prerequisites

- [Wazuh](https://wazuh.com/) 4.x or later
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) deployed on monitored endpoints (Windows, Linux, or macOS) for Sysmon-based rules
- Office 365 and/or AWS integrations configured in Wazuh for the corresponding cloud rules
- Google Workspace audit log ingestion via the Wazuh gcloud module or custom integration for Google Workspace rules
- Microsoft Purview audit log ingestion via the Wazuh Office 365 module or syslog forwarding for Purview rules
- Forcepoint syslog forwarding configured for Forcepoint rules
- Proofpoint TAP API integration or syslog forwarding configured for Proofpoint rules

## Severity Levels

Rule levels across all files in `rules/`, using the standard Wazuh level meanings:

| Level | Meaning | Count |
|-------|---------|-------|
| 0 | Ignored / base rule | 53 |
| 1 | None | 574 |
| 2 | System low priority notification | 8 |
| 3 | Successful or authorised event | 665 |
| 4 | System low priority error | 17 |
| 5 | User-generated error | 175 |
| 6 | Low-relevance attack | 43 |
| 7 | "Bad word" match | 40 |
| 8 | First-time seen event | 171 |
| 9 | Error from invalid source | 9 |
| 10 | Multiple user-generated errors | 469 |
| 11 | Integrity checking warning | 11 |
| 12 | High-importance event | 325 |
| 13 | Unusual error (high importance) | 731 |
| 14 | High-importance security event | 73 |
| 15 | Severe attack | 42 |
| 16 | — | 20 |

## Contributing

Contributions are welcome. To add or improve rules:

1. Fork this repository.
2. Create a feature branch (`git checkout -b my-new-rules`).
3. Add or modify rule files following the existing naming and ID conventions.
4. Ensure every rule includes a `<description>`, appropriate `<group>` tags, and MITRE ATT&CK `<id>` mappings where applicable.
5. Test your rules with `wazuh-analysisd -t` before submitting.
6. Open a pull request with a clear description of the changes.

### Rule ID Ranges

Each rule file should use its own ID range. Before adding a file, check the inventory below and [`RULE_ID_COLLISIONS.md`](RULE_ID_COLLISIONS.md), choose an unused range, and update both. Rules that apply to a single customer belong in the private repository, not here.

## Repository Contents

### Rule Files

Rule counts exclude `overwrite="yes"` rules, which redefine built-in Wazuh rules rather than adding new IDs.

| File | Lowest ID | Highest ID | Rules | Overrides |
|---|---:|---:|---:|---:|
| `rules/0685-gworkspace_rules.xml` | 64600 | 64700 | 22 | 0 |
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
| `rules/100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` | 100100 | 101282 | 864 | 0 |
| `rules/100500-InvisibleFerret.xml` | 100501 | 100505 | 5 | 0 |
| `rules/100535-win_powershell_rules.xml` | 100535 | 100550 | 12 | 0 |
| `rules/100610-domain_stats_rules.xml` | 100610 | 100615 | 6 | 0 |
| `rules/100620-misp.xml` | 100620 | 100622 | 3 | 0 |
| `rules/100623-opencti.xml` | 100623 | 100625 | 3 | 0 |
| `rules/100630-maltrail.xml` | 100630 | 100634 | 5 | 0 |
| `rules/100651-abuseipdb.xml` | 100651 | 100651 | 1 | 0 |
| `rules/100660-beelzebub.xml` | 100660 | 100660 | 1 | 0 |
| `rules/100700-Synology.xml` | 100700 | 100707 | 8 | 0 |
| `rules/100725-Forcepoint.xml` | 100100 | 100140 | 5 | 0 |
| `rules/100750-CiscoMeraki.xml` | 100000 | 100061 | 13 | 0 |
| `rules/101101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT2.xml` | 101101 | 101101 | 1 | 0 |
| `rules/101111-Sosaso_malware.xml` | 101111 | 101117 | 7 | 0 |
| `rules/101300-win_powershell_rules.xml` | 101300 | 101311 | 12 | 0 |
| `rules/101320-domain_stats_rules.xml` | 101320 | 101325 | 6 | 0 |
| `rules/101330-misp.xml` | 101330 | 101332 | 3 | 0 |
| `rules/101335-opencti.xml` | 101335 | 101337 | 3 | 0 |
| `rules/101340-maltrail.xml` | 101340 | 101344 | 5 | 0 |
| `rules/101350-abuseipdb.xml` | 101350 | 101350 | 1 | 0 |
| `rules/101355-beelzebub.xml` | 101355 | 101355 | 1 | 0 |
| `rules/101360-Synology.xml` | 101360 | 101366 | 7 | 0 |
| `rules/101370-MITRE_TECHNIQUES_FROM_SYSMON_EVENT2.xml` | 101370 | 101370 | 1 | 0 |
| `rules/101375-Sosaso_malware.xml` | 101375 | 101381 | 7 | 0 |
| `rules/102101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT3.xml` | 102101 | 102503 | 41 | 0 |
| `rules/102600-CiscoMeraki.xml` | 102600 | 102612 | 13 | 0 |
| `rules/103000-azure_waf.xml` | 103000 | 103999 | 30 | 0 |
| `rules/104000-azure_expanded_rules.xml` | 104001 | 104003 | 3 | 0 |
| `rules/104169-MITRE_TECHNIQUES_FROM_SYSMON_EVENT22.xml` | 104169 | 104171 | 3 | 0 |
| `rules/104177-socfortress_added.xml` | 104177 | 104178 | 2 | 0 |
| `rules/106101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT7.xml` | 106101 | 106131 | 31 | 0 |
| `rules/107250-Forcepoint.xml` | 107250 | 107254 | 5 | 0 |
| `rules/108000-office365.xml` | 108000 | 108152 | 153 | 0 |
| `rules/108500-Google_Workspace.xml` | 108500 | 108580 | 10 | 0 |
| `rules/108600-Microsoft_Purview.xml` | 108600 | 108673 | 29 | 0 |
| `rules/108700-Proofpoint.xml` | 108700 | 108792 | 22 | 0 |
| `rules/109000-microsoft_defender.xml` | 109000 | 109020 | 15 | 0 |
| `rules/109100-win_sysmon_new_events.xml` | 109203 | 109211 | 9 | 3 |
| `rules/109101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT10.xml` | 109101 | 109113 | 13 | 0 |
| `rules/110010-impacket.xml` | 110010 | 110011 | 2 | 0 |
| `rules/110101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT11.xml` | 110101 | 110123 | 17 | 0 |
| `rules/111101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT12.xml` | 111101 | 111148 | 48 | 0 |
| `rules/112101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT13.xml` | 112101 | 112168 | 68 | 0 |
| `rules/113101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT14.xml` | 113101 | 113141 | 41 | 0 |
| `rules/114101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT15.xml` | 114101 | 114102 | 2 | 0 |
| `rules/114131-sysmon_for_linux_rules.xml` | 114131 | 114200 | 12 | 0 |
| `rules/114177-MITRE_TECHNIQUES_FROM_SYSMON_EVENT6.xml` | 114177 | 114177 | 1 | 0 |
| `rules/116101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT17.xml` | 116101 | 116106 | 6 | 0 |
| `rules/117101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT18.xml` | 117101 | 117106 | 6 | 0 |
| `rules/117631-Data_Loss_Prevention.xml` | 107150 | 117821 | 200 | 0 |
| `rules/121101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT22.xml` | 121101 | 121103 | 3 | 0 |
| `rules/121201-MITRE_TECHNIQUES_FROM_SYSMON_EVENT6.xml` | 121201 | 121201 | 1 | 0 |
| `rules/200001-windows_chainsaw_rules.xml` | 200001 | 200008 | 8 | 0 |
| `rules/200050-chainsaw_sigma_rules.xml` | 200050 | 200056 | 7 | 0 |
| `rules/200070-sysmon_reload.xml` | 200070 | 200070 | 1 | 0 |
| `rules/200100-yara_rules.xml` | 200100 | 200103 | 4 | 0 |
| `rules/200110-auditd.xml` | 200110 | 200186 | 64 | 0 |
| `rules/200150-sysmon_for_linux_rules.xml` | 200150 | 200203 | 12 | 0 |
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
| `rules/200930-duo.xml` | 200930 | 200930 | 1 | 0 |
| `rules/200940-mimecast.xml` | 200940 | 200940 | 1 | 0 |
| `rules/200960-dfir_iris.xml` | 200960 | 200960 | 1 | 0 |
| `rules/200970-phishing.xml` | 200970 | 200970 | 1 | 0 |
| `rules/200980-socfortress.xml` | 200980 | 200986 | 7 | 0 |
| `rules/200990-healthcheck.xml` | 200990 | 200996 | 7 | 0 |
| `rules/201000-pentest-tools.xml` | 201000 | 201000 | 1 | 0 |
| `rules/201010-ad_inventory.xml` | 201010 | 201011 | 2 | 0 |
| `rules/201015-software.xml` | 201015 | 201015 | 1 | 0 |
| `rules/300001-win_sigma_rules_builtin.xml` | 300001 | 300007 | 7 | 0 |
| `rules/300100-cisco_secure_endpoint.xml` | 300100 | 300102 | 3 | 0 |
| `rules/400200-open-audit.xml` | 400201 | 400225 | 25 | 0 |
| `rules/500010-manager_logs.xml` | 500010 | 500010 | 1 | 0 |
| `rules/600000-active_response.xml` | 600000 | 600002 | 3 | 0 |
| `rules/700000-tetragon.xml` | 700001 | 700341 | 297 | 0 |
| `rules/701001-mongobleed.xml` | 701001 | 701011 | 4 | 0 |
| `rules/800000-malware.xml` | 800001 | 800210 | 39 | 0 |
| `rules/800100-socfortress_added.xml` | 800100 | 800101 | 2 | 0 |
| `rules/800114-socfortress_added.xml` | 800114 | 800115 | 2 | 0 |
| `rules/800750-pulse_agent_rules.xml` | 800750 | 800760 | 11 | 0 |
| `rules/900000-cyber_defence_rules.xml` | 96600 | 999956 | 518 | 8 |
| `rules/900000-exclusion_rules.xml` | 900001 | 900228 | 227 | 0 |
| `rules/910000-malware_detection_rules.xml` | 910101 | 910130 | 28 | 0 |
| `rules/920000-soc365.xml` | 890000 | 999956 | 161 | 2 |
| `rules/96600-snyk_rules.xml` | 96600 | 96601 | 2 | 0 |
| `rules/local_rules.xml` | 100200 | 100417 | 32 | 0 |
| `rules/razr_rules.xml` | 111900 | 111903 | 4 | 0 |
| `rules/snake_keylogger.xml` | 100300 | 100304 | 5 | 0 |

**Totals:** 110 rule files, 3413 rules, 13 overrides of built-in rules.

### Decoder Files

- `decoders/CEF_decoders.xml`
- `decoders/CIsco-Meraki.xml`
- `decoders/Forcepoint.xml`
- `decoders/Microsoft_Purview.xml`
- `decoders/Proofpoint.xml`
- `decoders/Synology.xml`
- `decoders/auditd_decoders.xml`
- `decoders/cisco-ise-decoders.xml`
- `decoders/custom_azure.xml`
- `decoders/decoder-linux-sysmon.xml`
- `decoders/decoder-manager-logs.xml`
- `decoders/decoder-synology.xml`
- `decoders/fortigate-descoders.xml`
- `decoders/frigidstealer_decoders.xml`
- `decoders/local_decoder.xml`
- `decoders/maltrail_decoders.xml`
- `decoders/meraki_decoders.xml`
- `decoders/mongodb-mongobleed-decoders.xml`
- `decoders/naxsi-opnsense_decoders.xml`
- `decoders/nextcloud_decoders.xml`
- `decoders/pfsense-decoders.xml`
- `decoders/pulse_agent_decoders.xml`
- `decoders/yara_decoders.xml`
- `decoders/zz_json_catchall_decoders.xml`

### CDB Lists

- `lists/amazon/aws-eventnames` (347 entries)
- `lists/amazon/aws-sources` (1 entries)
- `lists/audit-keys` (5 entries)
- `lists/bash_profile` (9 entries)
- `lists/blacklist-alienvault` (1 entries)
- `lists/cloudflare` (15 entries)
- `lists/common-ports` (32 entries)
- `lists/doge-big-balls-ransomware` (2 entries)
- `lists/hashes` (200 entries)
- `lists/known-scanners` (12 entries)
- `lists/lynx-malware-hashes` (1 entries)
- `lists/malicious-ioc/malicious-domains` (200 entries)
- `lists/malicious-ioc/malicious-ip` (199 entries)
- `lists/malicious-ioc/malware-hashes` (200 entries)
- `lists/malicious-powershell` (20 entries)
- `lists/security-eventchannel` (160 entries)

## Licence

This project is open source. See the repository for licence details.

## Author

**Peter Bassill** — [UK Cyber Defence](https://cyber-defence.io) ([peter@cyber-defence.io](mailto:peter@cyber-defence.io))