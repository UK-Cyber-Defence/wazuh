# Rule ID Collision Report

**Generated:** 2026-11-30 (UTC)
**Source:** rule files synchronised from the production Wazuh manager on 2026-11-30

---

## Summary

The public rule set contains **489 duplicated rule IDs** in **23 collision groups**. The private client rules (`client_rules.xml`) add no further collisions.

A collision here means the same rule ID is defined, without `overwrite="yes"`, in more than one file. When that happens `wazuh-analysisd` loads only the first definition it reads (files load in name order) and logs a duplicate-ID warning, so later definitions do not fire.

The collisions fall into two groups.

**1. Source files left in place after the May 2026 consolidation (423 IDs).** `900000-cyber_defence_rules.xml` was built on 2026-05-07 by merging nine rule files, and its header lists those files to delete from `/var/ossec/etc/rules/`. Six of them are still deployed: `900000-exclusion_rules.xml`, `910000-malware_detection_rules.xml`, `920000-soc365.xml`, `96600-snyk_rules.xml`, `razr_rules.xml` and `snake_keylogger.xml`. Because `900000-cyber_defence_rules.xml` sorts ahead of all six, its definitions win, but the older files still load and produce warnings. Deleting them, as the consolidated file's header says, clears this group.

**2. Overlaps with the Sysmon Event 1 file and Cisco Meraki (66 IDs).** `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` holds IDs 100100 to 101282, and several smaller files sit inside that range. `100750-CiscoMeraki.xml` uses IDs 100000 to 100061, which overlap four other files. This group was identified in the March 2026 report. The renumbering prepared for it then was never deployed, so it is still present on the live cluster.

When the client rules were moved to the private repository on 2026-11-30, 20 rules in `920000-soc365.xml` that duplicated client rules in `900000-cyber_defence_rules.xml` were removed. They were never loaded on the live cluster, so removing them changes nothing at run time.

## Collision Detail

| Files | Duplicated IDs | Count |
|---|---|---:|
| `900000-cyber_defence_rules.xml` / `900000-exclusion_rules.xml` | 900001–900054, 900056–900228 | 227 |
| `900000-cyber_defence_rules.xml` / `920000-soc365.xml` | 890000–890054, 890056–890072, 890077–890088, 890091–890096, 890099–890113, 890119–890120, 890124–890126, 890500 … (+17 more ranges) | 161 |
| `900000-cyber_defence_rules.xml` / `910000-malware_detection_rules.xml` | 910101–910110, 910115–910124, 910127–910130 | 24 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100535-win_powershell_rules.xml` | 100535–100545, 100550 | 12 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100700-Synology.xml` | 100700–100707 | 8 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `101111-Sosaso_malware.xml` | 101111–101117 | 7 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100610-domain_stats_rules.xml` | 100610–100615 | 6 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100725-Forcepoint.xml` | 100100, 100110, 100120, 100130, 100140 | 5 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100630-maltrail.xml` | 100630–100634 | 5 |
| `900000-cyber_defence_rules.xml` / `snake_keylogger.xml` | 100300–100304 | 5 |
| `100030-amazon_aws_cloudwatch.xml` / `100750-CiscoMeraki.xml` | 100030–100031, 100040–100041 | 4 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100500-InvisibleFerret.xml` | 100502–100505 | 4 |
| `900000-cyber_defence_rules.xml` / `razr_rules.xml` | 111900–111903 | 4 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100620-misp.xml` | 100620–100622 | 3 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100623-opencti.xml` | 100623–100625 | 3 |
| `100020-doge_big_balls_ransomware_rules.xml` / `100750-CiscoMeraki.xml` | 100020–100021 | 2 |
| `100060-win_sigcheck_rules.xml` / `100750-CiscoMeraki.xml` | 100060–100061 | 2 |
| `900000-cyber_defence_rules.xml` / `96600-snyk_rules.xml` | 96600–96601 | 2 |
| `100050-win_autoruns_rules.xml` / `100750-CiscoMeraki.xml` | 100050 | 1 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100651-abuseipdb.xml` | 100651 | 1 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `100660-beelzebub.xml` | 100660 | 1 |
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` / `101101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT2.xml` | 101101 | 1 |
| `800000-malware.xml` / `800100-socfortress_added.xml` | 800101 | 1 |

**Total:** 489 duplicated rule IDs in 23 collision groups.

## Other Observations

- `100725-Forcepoint.xml` and `107250-Forcepoint.xml` are both deployed. They contain the same five rules under different IDs, so Forcepoint events can alert twice. The 107250 copy does not collide with anything, which makes `100725-Forcepoint.xml` the one to retire.
- Rules 100501 to 100505 in `100500-InvisibleFerret.xml` chain to rules in `200150-sysmon_for_linux_rules.xml`, which loads later. IDs 100502 to 100505 also collide with the Sysmon Event 1 file.
- The live `rules/` directory also held `1` (an earlier draft of `900000-cyber_defence_rules.xml`), `100015_detection_rules.cml`, `100030-amazon_aws_cloudwatch.xml.bak` and `deerstealer_rules.xml.bak`. None of them is a rule file, so they are not in this repository and can be removed from the manager.

## How This Report Was Produced

Every `<rule>` element in `rules/*.xml` was read after removing XML comments, and each rule ID declared without `overwrite="yes"` was recorded against its file. Any ID recorded against more than one file appears above. Re-run the check after each synchronisation from the live manager.
