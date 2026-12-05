# Community Rules Import

**Searched:** 2026-12-04 (UTC), GitHub repositories pushed between 2025-12-04 and 2026-12-04
**Imported:** 233 rules and 10 decoder files, in IDs 220000 to 221307, for eleven products that neither this ruleset nor the stock Wazuh 4.14 ruleset covered and two recent Linux privilege-escalation vulnerabilities

## How the Search Was Done

Twelve GitHub repository searches ("wazuh rules", "wazuh decoders", "wazuh ruleset", "wazuh custom rules", "wazuh detection rules", "wazuh sigma" and similar, plus the `wazuh-rules` and `wazuh-decoders` topics), each limited to repositories pushed since 2025-12-04, returned 473 repositories. 135 of them contain Wazuh rule or decoder XML. Most are home labs, tutorials, Sigma conversions or copies of the Wazuh blog and SOCFortress rules, which this ruleset already holds, so the review concentrated on repositories that add a log source with no rules here or in the stock ruleset.

Only repositories with a permissive licence file (MIT, BSD or Apache-2.0) were imported. Code published without a licence cannot be reused, and GPL code would bring its licence with it into this repository. The licence of each source is kept in `licenses/`, and each imported file names its source repository, commit and licence in its header.

Each candidate was installed on a Wazuh 4.14.11 test manager alongside this ruleset and the private client rules, checked with `wazuh-analysisd -t`, and run through `wazuh-logtest` with the samples its author published or with lines written from the vendor's documented format.

## Imported

| Technology | Rule file | Rule IDs | Rules | Decoders | Source (licence) |
|---|---|---|---:|---|---|
| Ubiquiti UniFi (CEF export) | `rules/220000-unifi.xml` | 220000-220004 | 5 | `00-unifi_decoders.xml` | [benschugel/wazuh-detections](https://github.com/benschugel/wazuh-detections) (BSD-3-Clause) |
| MikroTik RouterOS | `rules/220100-mikrotik.xml` | 220100-220106 | 7 | `mikrotik_decoders.xml` | [H2FSpawn/wazuh-mikrotik-decoder](https://github.com/H2FSpawn/wazuh-mikrotik-decoder) (MIT) |
| WatchGuard Firebox | `rules/220200-watchguard.xml` | 220200-220207 | 8 | `watchguard_decoders.xml` | [avsuthar77/wazuh-watchguard-decoders](https://github.com/avsuthar77/wazuh-watchguard-decoders) (MIT) |
| Cisco Catalyst 1200 switches | `rules/220400-cisco_catalyst_1200.xml` | 220400-220455 | 56 | `cisco_catalyst_1200_decoders.xml` | [dominiktr/wazuh-decoders-rules](https://github.com/dominiktr/wazuh-decoders-rules) (MIT) |
| Aruba ClearPass (RADIUS accounting) | `rules/220500-aruba_clearpass.xml` | 220500-220505 | 6 | `aruba_clearpass_decoders.xml` | [SAMsploit1/wazuh-detections](https://github.com/SAMsploit1/wazuh-detections) (MIT) |
| QNAP NAS (QuLog) | `rules/220600-qnap.xml` | 220600-220618 | 19 | `qnap_decoders.xml` | [Halino/Wazuh-QNAP](https://github.com/Halino/Wazuh-QNAP) (MIT) |
| FileZilla Server | `rules/220700-filezilla.xml` | 220700-220708 | 9 | `filezilla_decoders.xml` | [Halino/Wazuh-FileZilla](https://github.com/Halino/Wazuh-FileZilla) (MIT) |
| 1Password (Events API) | `rules/220800-onepassword.xml` | 220800-220837 | 38 | `onepassword_decoders.xml` | [kboykov/wazuh-1password](https://github.com/kboykov/wazuh-1password) (MIT) |
| Atlassian Cloud (organisation audit log) | `rules/220900-atlassian.xml` | 220900-220922 | 23 | `atlassian_decoders.xml` | [kboykov/wazuh-atlassian](https://github.com/kboykov/wazuh-atlassian) (MIT) |
| Proxmox VE and Proxmox Backup Server | `rules/221000-proxmox.xml` | 221000-221039 | 40 | `proxmox_decoders.xml` | [captainobvious-sec/wazuh-field-notes](https://github.com/captainobvious-sec/wazuh-field-notes) (MIT) |
| Cowrie honeypot (JSON log) | `rules/221100-cowrie.xml` | 221100-221104 | 5 | stock `json` | [Goodbytes-cyber/honeypot-observatory](https://github.com/Goodbytes-cyber/honeypot-observatory) (MIT) |
| CVE-2026-43284 (Dirty Frag) | `rules/221200-dirty_frag.xml` | 221200-221208 | 9 | stock `auditd` | [k1shlabs/DIRTY-FRAG-Detection-with-Wazuh-4.14.4](https://github.com/k1shlabs/DIRTY-FRAG-Detection-with-Wazuh-4.14.4) (MIT) |
| CVE-2026-31431 (Copy Fail) | `rules/221300-copy_fail.xml` | 221300-221307 | 8 | stock `auditd` | [k1shlabs/COPY-FAIL-Detection-with-Wazuh-4.14.4](https://github.com/k1shlabs/COPY-FAIL-Detection-with-Wazuh-4.14.4) (MIT) |

Rule IDs were renumbered into a block of 100 per technology, in upstream order. References between a source's own rules follow the renumbering, and references to stock rules are unchanged. Each 100-ID block leaves room for local additions; 221400 to 229999 are free for future community imports.

### What Each Technology Needs

| Technology | Needs |
|---|---|
| UniFi | UniFi Network 9.3 or later with Activity Logging (SIEM integration, CEF) sent to the manager by syslog. |
| MikroTik | RouterOS remote logging of the `firewall`, `dhcp` and `system` topics to the manager. Firewall rules must have logging enabled to produce drop events. |
| WatchGuard | Firebox syslog in the default format (`msg_id="XXXX-XXXX"`). |
| Cisco Catalyst 1200 | Switch syslog to the manager (`%FACILITY-SEV-MNEMONIC` messages). |
| Aruba ClearPass | Syslog export of the RADIUS Accounting records. |
| QNAP | QuLog Center sending to a remote syslog server (program `qulogd`). |
| FileZilla Server | The server log forwarded with the `[FTP Session N ...]` prefix; the upstream README gives an agent `localfile` example. |
| 1Password | The upstream collector `onepassword_events.py`, which polls the 1Password Events API (an Events Reporting token) and writes JSON tagged `"op_integration":"1password"` for the agent or manager to read. |
| Atlassian | The upstream collector `integration/atlassian_events.py`, which polls the Atlassian organisation audit API (an organisation API key) and writes JSON tagged `"atl_integration":"atlassian"`. |
| Proxmox | Syslog or journal forwarding from the Proxmox VE and Proxmox Backup Server hosts. The rules extend the stock Proxmox VE rules (87200-87203). |
| Cowrie | The agent on the honeypot reading `cowrie.json` with `log_format json`. Every connection and failed login alerts at level 5, so expect volume from an internet-facing sensor. |
| Dirty Frag, Copy Fail | The upstream auditd rules on Linux endpoints, which tag the syscalls with the keys these rules look for (`dirty_frag_*`, `copy_fail_*`). The exploit-chain rules (221207, 221208, 221304, 221307) fire at level 15 when the two syscalls of the exploit come from one process within two minutes. |

## Changes Made on Import

Testing found faults in five of the sources. Each change is also described in the header of the file it was made in.

| File | Change | Reason |
|---|---|---|
| `decoders/00-unifi_decoders.xml` | Name starts with `00-`; prematch `^0\|Ubiquiti\|UniFi` added to `unifi-cef` | Our generic `CEF` decoder (`CEF_decoders.xml`) loads before any lower-case file name and claimed the UniFi lines, which rule 101340 then silenced. Upstream's `unifi-cef` matched the CEF program name alone; loaded first, it would in turn have taken Maltrail's CEF lines and broken the Maltrail rules. |
| `decoders/mikrotik_decoders.xml` | `firewall,`, `dhcp,` and `system,` prematches anchored to the start of the message | Upstream matched those words anywhere in any log. |
| `decoders/watchguard_decoders.xml` | Every prematch requires a WatchGuard `msg_id` before the upstream phrase | Upstream matched phrases such as "was rejected" and "VPN user" anywhere in any log. |
| `rules/220200-watchguard.xml` | Levels: successful management login 12 to 5, successful VPN login 12 to 3, single failed WSM and IKEv2 logins 12 to 5, alias added 12 to 8 | Upstream raised every one of these at level 12, the same as a confirmed attack. |
| `decoders/filezilla_decoders.xml` | Prematch narrowed from `Session N ` anywhere to `[FTP Session N ` | Upstream matched any log containing "Session" and a number. |
| `decoders/aruba_clearpass_decoders.xml` | The status, session and terminate-cause decoders renamed `aruba-clearpass-fields` | Wazuh applies only the first matching child decoder unless the children share a name, so the status and terminate-cause fields were never extracted and the start, stop and both correlation rules could not fire. |

## Considered and Not Imported

| Source | Technology | Reason |
|---|---|---|
| kboykov/wazuh-infoblox-ruleset (MIT) | Infoblox Data Connector | Decodes the CEF header but no fields on Wazuh 4.14: it relies on Wazuh moving to the next child decoder when one fails, which Wazuh does not do. Needs its decoders rewritten before use. |
| dominiktr/wazuh-decoders-rules, Zyxel part (MIT) | Zyxel switches | The decoders expect the timestamp and host name in the message, but Wazuh's syslog pre-decoder removes them first, so nothing decodes. |
| AltdarkAde/wazuh-huawei-switch-integration (MIT) | Huawei switches | Rules name child decoders in `decoded_as`, which Wazuh never matches, and the field regex uses syntax OS_Regex does not support; the parent decoder matches "HUAWEI" anywhere. |
| V1p3rL0rd/ksc-integration-with-wazuh-siem (MIT) | Kaspersky Security Center | Works, but alert descriptions are in Russian. |
| mlandf/wazuh-bitwarden-integration, timohissink/vault-event-monitor (MIT) | Bitwarden | The decoder matches any `[ABC] ` log level tag in any log; the second has no decoder. |
| horrorshow21/Wazuh-Unifi-UDMPFWLogs (MIT) | UniFi Dream Machine firewall syslog | Only matches devices whose host name is `UDMPRO`. |
| Halino/Wazuh-Unifi, evangress/wazuh-unifi-rules, xcod3/unifi-wazuh (MIT) | UniFi | Superseded by the chosen UniFi source; the first fails to load (invalid regex), the second needs a decoder it does not ship. |
| ivanorzu/panel-zabbix-wazuh (MIT) | MikroTik | A level-0 base rule ends every MikroTik event. |
| INFOKOM-KI/Zimbra-CVE-2026-73570-Rules (MIT) | Zimbra | The parent rule is still the placeholder `XXXXXX`. |
| RealNim/wazuh-SIEM-detection-rules (MIT) | Oracle database | The decoder fails to load (invalid regex); stock Wazuh covers Oracle. |
| alonsobsd/wazuh-freebsd-ruleset (BSD-3-Clause) | FreeBSD | Account rules key on an unrelated decoder and the package rules have no conditions. |
| DyMeX/wazuh-rules-selfhosted (MIT) | Home Assistant, Vaultwarden, Stalwart | Overwrites a stock web rule and needs a list it does not ship. |
| danishrafiquekhan/wazuh-cowrie-ruleset (MIT) | Cowrie | Its base rule claims any JSON event with a `sensor` field; the chosen Cowrie source keys on Cowrie's own event IDs. |
| sakkarose/wazuh-rac, romulo-cruz/Wazuh-IOC-Rules | Various | GPL-derived from the Wazuh ruleset, or a licence template never filled in; both largely repeat rules held here. |
| G0urmetD/Wazuh-Log-Sorcery, BeardedTinker/wazuh-homelab-security, mjvmsteixeira/wazuh-database-compliance | Passwork, home-lab services, database audit | Niche, home-lab, or already covered by stock rules (MySQL audit, SQL Server, PostgreSQL). |

### Not Licensed for Reuse

These repositories were updated in the last year and cover technologies this ruleset lacks, but carry no licence or a GPL licence. Their authors would need to grant a permissive licence, or the content would have to be written independently.

| Repository | Technology | Licence |
|---|---|---|
| [JoernSchoenyan/Sophos-Wazuh-SOC](https://github.com/JoernSchoenyan/Sophos-Wazuh-SOC) | Sophos Firewall | GPL-2.0 |
| [kboykov/wazuh-fortigate-v7](https://github.com/kboykov/wazuh-fortigate-v7) | FortiGate (FortiOS 7) | none |
| [bayusky/wazuh-custom-rules-and-decoders](https://github.com/bayusky/wazuh-custom-rules-and-decoders) | Assorted devices | GPL-2.0 |
| [xArshh/Wazuh-MikroTik-Integration](https://github.com/xArshh/Wazuh-MikroTik-Integration) | MikroTik | none |
| [ph0tacular/unifi-wazuh](https://github.com/ph0tacular/unifi-wazuh) | UniFi | none |
| [NucleiAv/caddy-detection-rules](https://github.com/NucleiAv/caddy-detection-rules) | Caddy web server | GPL-3.0 |
| [fredycibersec/ENS-Wazuh-integration](https://github.com/fredycibersec/ENS-Wazuh-integration) | Spanish ENS compliance | GPL-2.0 |

## Testing

- `wazuh-analysisd -t` reports no warnings, and `tools/check-duplicates.py . ../wazuh-private` finds no duplicate rule IDs, rules or decoder names.
- **Samples.** UniFi (IPS and Wi-Fi), MikroTik (18 lines), WatchGuard (7), Cisco Catalyst 1200 (10), ClearPass (7, including both correlations), QNAP (10), FileZilla (7), Proxmox VE and Backup Server, Cowrie and the Dirty Frag and Copy Fail audit records all decode with the new decoders and raise the intended rules. Both exploit chains reach level 15, and an ordinary audited command stays on its stock rule.
- **Generated events.** One event built from each rule's conditions: 33 of 33 1Password events, 22 of 22 Atlassian events and 5 of 5 Cowrie events raised the intended rule or another rule of the same source.
- **Existing rules.** All 91 events built for existing rules that share a parent with an imported rule gave the same result with and without the import.
- **Existing decoders.** A Maltrail CEF line, Cisco IOS, pfSense, YARA, sshd, sudo, systemd-logind and FortiGate lines, and a kernel line containing the words the original decoders matched, all still reach their usual decoders and rules.
