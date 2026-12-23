# SOCFortress Ruleset Sync

**Compared:** 2026-12-01 (UTC), against a snapshot of [socfortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) (`main`, files dated 2026-11-30)
**Result:** every upstream rule and decoder is now in this ruleset, or is deliberately left out for the reasons below.

Much of this ruleset began as the SOCFortress ruleset, and several of its files were renumbered or merged when they were brought in (see [`RULE_ID_COLLISIONS.md`](RULE_ID_COLLISIONS.md)). Matching by file name or rule ID would therefore miss renumbered rules and report false gaps. The comparison matched each upstream rule by its logic and description instead: first the same ID with the same logic, then the same logic under another ID, then the same description. `tools/compare-upstream.py` repeats the comparison for a future sync.

## Result of the Comparison

| Upstream rules | Count |
|---|---:|
| Already present with the same ID and logic | 1,172 |
| Already present under another ID (renumbered here) | 912 |
| Present here in a corrected or deliberately different form | 47 |
| Missing, now imported | 792 |
| **Total** | **2,923** |

All 105 upstream decoders were already present and identical. No lists were missing.

## What Was Imported

| File in this repository | Rule IDs | Rules | Upstream source |
|---|---|---:|---|
| `rules/210000-agentic_ai_suricata.xml` | 210000-210002 | 3 | `Agentic AI Attacks/` |
| `rules/210100-agentic_ai_aws.xml` | 210100-210111 | 8 | `Agentic AI Attacks/` |
| `rules/210200-agentic_ai_yara.xml` | 210200-210201 | 2 | `Agentic AI Attacks/` |
| `rules/211000-agentic_ai_windows.xml` | 211000-211234 | 235 | `Agentic AI Attacks/` |
| `rules/212000-agentic_ai_linux.xml` | 212000-212343 | 344 | `Agentic AI Attacks/` |
| `rules/213000-agentic_ai_web.xml` | 213000-213085 | 86 | `Agentic AI Attacks/` |
| `rules/700400-pingcastle.xml` | 700400-700420 | 16 | `Pingcastle/` |
| `rules/sysmon_sensor_health_rules.xml` | 200600-200666 | 25 | `Windows_Sysmon/` |
| `rules/111101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT12.xml` | 111149-111152 | 4 | ETW autologger tampering, `Windows_Sysmon/` |
| `rules/112101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT13.xml` | 112169-112172 | 4 | ETW autologger tampering, `Windows_Sysmon/` |
| `rules/113101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT14.xml` | 113142-113143 | 2 | ETW autologger tampering, `Windows_Sysmon/` |
| `rules/101300-win_powershell_rules.xml` | 101400-101458 | 59 | PowerShell script-block rules, `Windows Powershell/` (renumbered) |
| `rules/100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` | 101283 | 1 | XCopy Archiving, upstream 101177 (renumbered) |
| `rules/114131-sysmon_for_linux_rules.xml` | 114139-114141 | 3 | Wazuh and Zabbix agent noise, upstream 200200-200202 (renumbered) |

The Agentic AI Attacks rules are SOCFortress's Wazuh conversion of the [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) rules (MIT). They detect attack frameworks that hand an intrusion to AI agents (HexStrike, PentAGI, Strix, Cairn and about 60 more) in Sysmon for Windows and Linux, web access logs, Suricata, YARA and AWS CloudTrail. Upstream marks every rule experimental: a match is a lead, and authorised testers using these tools will also trigger them. The upstream folder's README and `COVERAGE.md` describe each rule's source.

### What Each Import Needs

| Rules | Needs |
|---|---|
| 211000 Windows | Sysmon for Windows. Events 11 and 22 only fire for what the Sysmon configuration logs. |
| 212000 Linux, 114139-114141 | Sysmon for Linux with `decoders/decoder-linux-sysmon.xml` (already deployed). |
| 213000 Web | Apache or Nginx access logs in common or combined format, read by the stock `web-accesslog` decoder. |
| 210000 Suricata | The ThreatDefence Suricata ruleset (`suricata-update add-source agentic-attack-detections https://github.com/ThreatDefence/agentic-attack-detections/releases/latest/download/agentic-attack-detections.rules`). |
| 210200 YARA | The ThreatDefence YARA rules compiled into the SOCFortress YARA scan, which prints rule metadata (`-m`). |
| 210100 AWS | CloudTrail through the Wazuh AWS module. Baseline the two burst rules (210110, 210111) before alerting on them. |
| 700400 PingCastle | The upstream PingCastle active response (`Pingcastle/findings.ps1`), which writes JSON lines to `active-responses.log`. |
| 200600 Sysmon health | Nothing for 200600-200621 (System channel and Sysmon Events 4, 16 and 255). 200630-200666 need the upstream `sysmon_watchdog.ps1` wodle, and 200640-200641 the upstream Sysmon configuration reload script. |
| ETW autologger | Removed on 2026-12-23 (see below): it needs the SOCFortress Sysmon configuration, and sysmon-modular does not log the autologger keys at all. |

### Changes Made on Import

| Rule | Change | Reason |
|---|---|---|
| 212000-212343 | Parents 200151 and 200155 changed to 114132 and 114136 | This ruleset numbers the Linux Sysmon chain 114131-114138 (upstream 200150-200157). |
| 101400-101458 | Renumbered from upstream 100551-100559 and 101300-101349, in upstream order; each rule names its upstream ID in a comment | The upstream IDs collide with rules in this ruleset. |
| 101400-101458 | `not_match_key` check against `etc/lists/malicious-powershell` added | Wazuh tries a rule's children from the highest level down, so these level-10 rules are tried before 101306 (level 3). Without the check, a script block in the malicious-powershell list would fire a generic level-10 rule instead of 101308 (level 12). |
| 101453 (upstream 101344) | `$doit` written as `\x24doit`, and the `$` removed from the description | Wazuh reads `$doit` as an XML variable and refuses to load the whole file, which would also have disabled the existing PowerShell rules. |
| 101283 | Renumbered from upstream 101177 | In this ruleset 101177 is "xcopy Web Shell to IIS Path". |
| 114139-114141 | Renumbered from upstream 200200-200202, parents re-pointed to 114133, 114136 and 114138 | As for 212000 above. |
| `sysmon_sensor_health_rules.xml` | Upstream file name kept | 200640 and 200641 are children of 600002, so the file must load after `600000-active_response.xml`. A numbered name would load it too early. |

### Removed on 2026-12-23

The technique rules (`*-MITRE_TECHNIQUES_FROM_SYSMON_EVENT*.xml`) match the rule name that the endpoint's Sysmon configuration writes into an event. Upstream writes most of them for the SOCFortress Sysmon configuration, which a licensed CoPilot distributes. The rule names seen from the endpoints this ruleset serves are those of sysmon-modular, which never writes the SOCFortress names, so the rules could not fire. They were removed, and should not be imported again while that is so. A later comparison will report them as missing; that is expected.

| Upstream file | Rule IDs here | Rules | What they were |
|---|---|---:|---|
| `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml` | 100575, 100610-101283 (those present), except the nineteen below | 651 | Process rules named for the SOCFortress configuration's filters, level 13 here; 101283 (XCopy Archiving) is among them |
| `106101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT7.xml` | 106121-106126, 106128-106131 | 10 | Image-load rules, as above |
| `109101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT10.xml` | 109106-109112 | 7 | Names that are written for other event types, never for process access |
| `111101-`, `112101-`, `113101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT12/13/14.xml` | 111147-111152, 112158-112172, 113141-113143 | 24 | Registry rules, as above, including ETW autologger tampering and its children. sysmon-modular excludes the autologger keys, so those events never arrive |

Nineteen of the process rules were kept under their IDs with conditions of our own that read the command line, in `rules/100629-sysmon_process_detections.xml`: 100629, 100658, 100678, 100700, 100763, 100849, 100889, 100900, 100904, 100920, 100943, 101039, 101050, 101053, 101056, 101204, 101224, 101233 and 101272. A later comparison will report these as present with different logic; that too is expected.

`tools/lint-rules.py` now fails on a technique rule whose name sysmon-modular has never written (`tests/sysmon-modular-rule-names.txt`). If the estate moves to the SOCFortress Sysmon configuration, restore these rules from Git history (the commit before this change) and extend that list.

Removed at the same time, because another rule always took their events first: 100171-100187 and 100523-100592 (duplicates inside the event 1 file), 100510, 100514, 100521, 111142, 112152, the test rule 112145, 111145, and `121101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT22.xml` (121101-121103; event 22 is recorded by the override of 61644 in `109100-win_sysmon_new_events.xml`). [`FAULT_FIXES.md`](FAULT_FIXES.md) gives the reason for each.

### Not Imported

| Upstream | Reason |
|---|---|
| `Exclusion Rules/900000-exclusion_rules.xml` | Merged into `900000-cyber_defence_rules.xml` in May 2026. Of the 46 rules that differ, 44 are corrections made here: 900040 upstream ends its pattern with an empty alternative, so it would exclude every process-access event; 900086 upstream has a stray `>` that stops it matching; and 42 Event 7 exclusions upstream use the group `sysmon_event_7`, which no rule carries (the stock group is `sysmon_event7`, which this ruleset uses). The other two, 900019 and 900021, were correct upstream and wrong here (see item 4 below). |
| `Sysmon Linux/200150-sysmon_for_linux_rules.xml` (except 200200-200202) | This ruleset uses the same rules as 114131-114138. The one difference, the event ID pattern of the root rule, was a fault here (see item 1 below). |
| Duplicated older copies (`100535`, `100610`, `100620`, `100623`, `100630`, `100651`, `100660`, `101101`, `800100`, `96600`) | Already present under other IDs, as recorded in `RULE_ID_COLLISIONS.md`. |

## Faults Found in Existing Rules and Fixed

Testing the imported rules exposed four faults in this ruleset that had stopped detections from firing on the live cluster.

1. **The Linux Sysmon chain never fired.** Rule 114131 tested `system.eventID` against `.+`. In Wazuh's OS_Regex an unescaped dot is a literal dot, so no event ID matched and every Sysmon for Linux event was dropped without an alert. This silenced `114131-sysmon_for_linux_rules.xml`, `117631-Data_Loss_Prevention.xml`, the Linux rules in `900000-cyber_defence_rules.xml` (including InvisibleFerret 999506-999510) and `999000-hive_indicators.xml`, and the Koske and Auto-color blog rules. The pattern is now `\.+`, as upstream has it. **Linux hosts running Sysmon for Linux will start to alert**, at level 3 for every event unless a more specific rule matches.
2. **The SOCFortress YARA rules never fired.** `YARA_decoder` in `decoders/local_decoder.xml` matched the prefix `wazuh-YARA:` with OS_Match, which ignores case, and it loads before `yara_decoders.xml`. It therefore also claimed the SOCFortress scanner's `wazuh-yara: info: ...` lines, which then ended at the level-0 rule 999900. The prefix is now matched case-sensitively with PCRE2, so each scanner format reaches its own decoder: SOCFortress-format matches fire 200103 (level 12) and the Wazuh-documentation format still fires 999901.
3. **HashiCorp Vault response rules 134210 and 134211** used the same `.+` pattern. 134211 (failed request, level 7) could never match and 134210 matched every response. Both now use `\.+`.
4. **Exclusions 900019 and 900021** used the group `sysmon_event_1`, which no rule carries, so they never fired. Rules 890016 and 890018 have the same logic under the correct group `sysmon_event1`, so 900019 and 900021 have been removed.

## Faults Found and Left for Review

These were outside the scope of the sync and were reported rather than changed. All three were fixed on 2026-12-05 and are described in [`FAULT_FIXES.md`](FAULT_FIXES.md). One statement made here was wrong: 995817 and 995819 were correctly placed under 61644, because `rules/109100-win_sysmon_new_events.xml` redefines 61644 as Sysmon Event 22 (DNS), and they did fire. 942050 to 942052 were under the wrong parent and could not fire; they are now under 61609 (Event 7) and 61608 (Event 6).

## Testing

Tests ran on a Wazuh 4.14.11 manager with this repository and the private repository loaded together.

- `wazuh-analysisd -t` reports no warnings or errors, and `tools/check-duplicates.py . ../wazuh-private` finds no duplicates (158 rule files, 4,163 rules).
- **Existing rules.** Wazuh tries the children of a rule with level-0 children first, then the rest from the highest level down, and uses load order only to break ties. A new rule can therefore take events from an existing rule in any file, not only in files that load after it. Events were built from the conditions of all 1,665 existing rules that share a parent with an imported rule, and 1,593 of them could be generated. They were run against `main` (with fixes 1 and 3 above applied, so that their effect is not counted here) and against this branch. 1,584 gave the same result. Six Sysmon Event 16 events that raised no alert now raise 200620 (Sysmon configuration changed, level 3), one PowerShell script block containing `Invoke-Command` now raises 101433 (level 10) instead of the generic 101306 (level 3) (101433 was removed on 2026-12-05; see [`FAULT_FIXES.md`](FAULT_FIXES.md#removed-after-review)), and two RevStealer events changed because 136316 is a frequency rule whose result depends on the order of earlier events. No existing detection was lost or lowered.
- **Imported rules.** One event was built from each imported rule's conditions (754 events). 697 fired the intended rule, 21 fired another imported rule, and 11 kept an existing rule of the same or higher level, which is Wazuh's normal precedence. The remaining 25 could not be generated faithfully (frequency inputs, lookaround patterns, YARA text and System-channel events). These were then tested with events written by hand: the Suricata rules (high and low confidence, plus an ET alert that correctly stays on 100003), the YARA rules (ThreatDefence high and low, another SOCFortress match, which fires 200103, and the Wazuh-documentation format, which fires 999901), the Sysmon service crash and stop (200600, 200601), Sysmon Event 255 fatal error and queue drop (200610, 200611), and the configuration reload error and warning (200640, 200641). All of them fired as intended.
- **Wazuh blog rules (re-check).** The load-order test for the Wazuh blog import in [`WAZUH_BLOG_COVERAGE.md`](WAZUH_BLOG_COVERAGE.md#load-order) used a rule loader that missed rules following a per-rule `<group>` tag, and it only checked rules that load after the blog files. It was repeated with the corrected tool against all 1,801 existing rules that share a parent with a blog rule: 1,711 of 1,715 events gave the same result with and without the blog files. The other four are DLL files created outside the usual system and application folders, which stock rules 92217 and 92227 reported at level 6 and blog rule 136004 (Windows privilege escalation) now reports at level 10.

## Repeating the Comparison

```bash
git clone https://github.com/socfortress/Wazuh-Rules /tmp/socfortress
python3 -I tools/compare-upstream.py /tmp/socfortress /tmp/compare.json . ../wazuh-private
```

The script prints a count per status and lists every upstream file with rules that are neither identical nor renumbered here, and it writes each rule's status to the JSON file. It reads the files as text and runs nothing from them. After this sync the only rule it reports as missing is upstream 101344, because its `$doit` pattern was rewritten here as 101453 (see Changes Made on Import); the Linux agentic rules show as `same_id_variant` because of their re-pointed parents.

## Licence and Attribution

The rules in this sync come from [socfortress/Wazuh-Rules](https://github.com/socfortress/Wazuh-Rules) (MIT licence). The Agentic AI Attacks rules are SOCFortress's conversion of [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT licence). Each imported file keeps its upstream header and credits.
