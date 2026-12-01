# Duplicate Check and Clean-up Record

**Last checked:** 2026-11-30 (UTC)
**Result:** no duplicate rule IDs, no duplicate rules, decoders or list entries, and no rule that chains to a rule loaded after it.

Run the check before every commit and after every synchronisation from the live manager. Include the private repository when you have it, because Wazuh loads both together:

```bash
python3 tools/check-duplicates.py . ../wazuh-private
```

The script exits non-zero if it finds a rule ID defined more than once, a rule identical to an earlier rule with the same parent (Wazuh stops at the first child rule that matches, so the later copy can never fire), a rule chaining to a rule that loads after it, a decoder defined more than once, or a repeated CDB list key or list file.

## What the Clean-up on 2026-11-30 Changed

The rule set synchronised from the live cluster contained 489 duplicated rule IDs, 87 rules that repeated an earlier rule, 25 superseded files, and duplicated decoders and list entries. They came from two sources. The first was the May 2026 consolidation into `900000-cyber_defence_rules.xml`, whose source files were left deployed. The second was the March 2026 renumbering, whose renumbered copies were deployed alongside the originals rather than replacing them.

### Rule Files Removed

| File | Reason |
|---|---|
| `100500-InvisibleFerret.xml` | Superseded by section 6 of 900000-cyber_defence_rules.xml; 4 rule IDs collided and the fifth chained to a rule loaded after it. |
| `100535-win_powershell_rules.xml` | Older copy of 101300-win_powershell_rules.xml; every rule ID collided with 100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml. |
| `100610-domain_stats_rules.xml` | Older copy of 101320-domain_stats_rules.xml; every rule ID collided with the Sysmon Event 1 file. |
| `100620-misp.xml` | Older copy of the MISP rules in 900000-cyber_defence_rules.xml; every rule ID collided with the Sysmon Event 1 file. |
| `100623-opencti.xml` | Older copy of 101335-opencti.xml; every rule ID collided with the Sysmon Event 1 file. |
| `100630-maltrail.xml` | Older copy of 101340-maltrail.xml; every rule ID collided with the Sysmon Event 1 file. |
| `100651-abuseipdb.xml` | Older copy of 101350-abuseipdb.xml; rule ID collided with the Sysmon Event 1 file. |
| `100660-beelzebub.xml` | Older copy of 101355-beelzebub.xml; rule ID collided with the Sysmon Event 1 file. |
| `100700-Synology.xml` | Older copy of 101360-Synology.xml; every rule ID collided with the Sysmon Event 1 file. |
| `100725-Forcepoint.xml` | Older copy of 107250-Forcepoint.xml; every rule ID collided with the Sysmon Event 1 file. |
| `100750-CiscoMeraki.xml` | Older copy of 102600-CiscoMeraki.xml; 9 of its 13 rule IDs collided with other files. |
| `101101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT2.xml` | Older copy of 101370-MITRE_TECHNIQUES_FROM_SYSMON_EVENT2.xml; rule ID collided with the Sysmon Event 1 file. |
| `101111-Sosaso_malware.xml` | Older copy of 101375-Sosaso_malware.xml; every rule ID collided with the Sysmon Event 1 file. |
| `101330-misp.xml` | Older copy of the MISP rules in 900000-cyber_defence_rules.xml (section 15). |
| `104169-MITRE_TECHNIQUES_FROM_SYSMON_EVENT22.xml` | Older copy of 121101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT22.xml, which 900000-cyber_defence_rules.xml chains to. |
| `104177-socfortress_added.xml` | Older copy of 800114-socfortress_added.xml. |
| `114177-MITRE_TECHNIQUES_FROM_SYSMON_EVENT6.xml` | Older copy of 121201-MITRE_TECHNIQUES_FROM_SYSMON_EVENT6.xml. |
| `200150-sysmon_for_linux_rules.xml` | Older copy of 114131-sysmon_for_linux_rules.xml, the maintained copy that 117631-Data_Loss_Prevention.xml chains to (references in 900000-cyber_defence_rules.xml re-pointed). |
| `800100-socfortress_added.xml` | Older copy of 800114-socfortress_added.xml; one rule ID collided with 800000-malware.xml. |
| `900000-exclusion_rules.xml` | Merged into 900000-cyber_defence_rules.xml (May 2026); every rule ID collided with it. |
| `910000-malware_detection_rules.xml` | Merged into 900000-cyber_defence_rules.xml (May 2026); the two rules not yet merged (910125, 910126) were moved there. |
| `920000-soc365.xml` | Merged into 900000-cyber_defence_rules.xml (May 2026); every rule collided with or duplicated it. |
| `96600-snyk_rules.xml` | Merged into 900000-cyber_defence_rules.xml (May 2026). |
| `razr_rules.xml` | Merged into 900000-cyber_defence_rules.xml (May 2026). |
| `snake_keylogger.xml` | Merged into 900000-cyber_defence_rules.xml (May 2026). |

`deploy.sh` removes all of these from the manager through `retired.txt`, together with four stray files found in the live rules directory: `1` (an earlier draft of `900000-cyber_defence_rules.xml`), `100015_detection_rules.cml`, `100030-amazon_aws_cloudwatch.xml.bak` and `deerstealer_rules.xml.bak`. It backs up the rules directory before removing anything.

### Repeated Rules Removed

These rules were identical to an earlier rule with the same parent, so they could never fire.

| File | Rules removed |
|---|---:|
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` | 4 |
| `102101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT3.xml` | 1 |
| `106101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT7.xml` | 2 |
| `114131-sysmon_for_linux_rules.xml` | 3 |
| `400200-open-audit.xml` | 1 |
| `700000-tetragon.xml` | 2 |
| `900000-cyber_defence_rules.xml` | 73 |

One repeated rule was removed from the private `client_rules.xml` for the same reason.

### Rules Moved or Re-pointed

Rules 910125 and 910126 (RealBlindingEDR service-stop detection) were the only rules in `910000-malware_detection_rules.xml` not yet merged into `900000-cyber_defence_rules.xml`. They have been moved there, next to rule 910124.

Five InvisibleFerret rules in `900000-cyber_defence_rules.xml` (999506 to 999510) chained to Linux Sysmon rules in `200150-sysmon_for_linux_rules.xml`. That file was an older copy of `114131-sysmon_for_linux_rules.xml`, which loaded first and took every Linux Sysmon event, so the five rules never fired. They now chain to the matching rules in `114131-sysmon_for_linux_rules.xml` (114133, 114136 and 114138). `114131-sysmon_for_linux_rules.xml` was kept because `117631-Data_Loss_Prevention.xml` depends on it.

### Decoders and Lists

`decoders/Synology.xml` was identical to `decoders/decoder-synology.xml` and has been removed. Four FortiGate decoders repeated within `decoders/fortigate-descoders.xml` have been removed. `lists/malicious-ioc/malware-hashes` is identical to `lists/hashes`, which is the list the rules in this repository use. It was removed in the clean-up and restored on 2026-12-01, because `ossec.conf` still declares it and rule 99901, which is on the manager but not yet in this repository, looks it up; without the file Wazuh drops that rule. It is the only duplicate `tools/check-duplicates.py` allows, and it can go once rule 99901 is brought into the repository and pointed at `etc/lists/hashes`. In `lists/hashes`, one SHA-256 key appeared twice, labelled SmokeLoader and Gh0stRAT. The second entry has been removed, because a CDB lookup returns the first.

## Effect on Alerting

Apart from the changes below, every rule that could fire on the live cluster still fires with the same logic, level and description. Some alerts will now carry a different rule ID, because the copy that was loading first has been removed in favour of the maintained copy. This affects Sysmon Event 22 (now 121101 to 121103, previously 104169 to 104171), Sysmon Event 6 (now 121201, previously 114177), the MISP rules (now 942004 to 942006, previously 101330 to 101332), the SOCFortress additions (now 800114 and 800115, previously 104177 and 104178) and Cisco Meraki (now 102601 to 102603, previously 100001, 100010 and 100011). Dashboards, reports or Pulse queries that filter on the old IDs need the new ones.

Three changes alter alerting. The six InvisibleFerret and Defender rules (999506 to 999510 and 900074) that could not fire before can now fire. The old Meraki catch-all, rule 100000, has gone. It matched every JSON-decoded event on the manager and labelled it "Generic Meraki event". Its replacement, 102600, requires a Meraki field, so JSON events from other sources may now reach their own rules and raise alerts that were previously absorbed. Rule 800100 (ETW tampering) has gone. It was attached to the wrong parent, and 800114 covers the same detection under the correct one.

## Remaining Overlap to Review

`decoders/CEF_decoders.xml` and `decoders/maltrail_decoders.xml` both define a parent decoder named `CEF` with different matching and different child decoders. This is not an identical duplicate, so it has been left in place. Consolidate it once the Maltrail rules have been tested against both decoders.
