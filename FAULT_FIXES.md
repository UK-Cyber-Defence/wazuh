# Fault Fixes on 2026-12-05

This document records the faults fixed on 2026-12-05. Before then, these faults had stopped rules in this ruleset from firing, or had made them fire on the wrong events. Five of the faults were already known from the SOCFortress sync (see [`SOCFORTRESS_SYNC.md`](SOCFORTRESS_SYNC.md#faults-found-and-left-for-review)). The rest were found while testing those fixes against realistic Windows events. Every fix was tested on a Wazuh 4.14 manager, and the results are given at the end.

## Alerting Changes to Expect After Deployment

Most of these fixes bring detections back that were silently off. Once this version is deployed, the following alerts will appear for the first time or at a different level.

The stock Wazuh detections 61618, 61634, 61638 and 61640 (svchost, taskhost, dllhost and explorer started by an unexpected parent, level 12), 91822 (PowerShell `Invoke-Command`, level 12) and 92055 (auto-elevating `fodhelper` or `ComputerDefaults`, level 12) fire again, together with the children written for them in this ruleset. Ordinary launches of those four Windows processes by their usual parents still appear at level 3 as process creation, as they did before. Processes whose SHA256 hash was listed as known good also stay at level 3 rather than level 12.

The Maltrail rules 101341 to 101343 (levels 3, 7 and 10) fire for the first time. CEF events from products other than Maltrail and UniFi, which were previously discarded, now raise 101345 (level 3), 101346 (vendor severity 7 or 8, level 7) or 101347 (vendor severity 9 or 10, level 10).

The Microsoft Defender uplift rules 800700 and 800701 (severe Trojan, ransomware, worm, backdoor or exploit detections, level 14 with e-mail) fire for the first time. The same applies to 112146 (LSA notification package change, level 10), the Chosen Brick rules 995811, 995812 and 995814 to 995816, and the correlation 995825 that depends on them. It also applies to the DLL and driver sideloading rules 942050 to 942052 (level 16) and the data loss prevention rules 117796 to 117799.

Several false-positive suppressions start to work: the OneDrive, Dell, Windows Admin Center, Azure VM extension and Windows Setup exclusions (990418 to 990449) and the NinjaRMM `Invoke-Command` exclusion (990454). The events they cover will raise fewer alerts than before.

## Faults Fixed

1. **Rule 101340 discarded every CEF event that was not from Maltrail, and the Maltrail rules never fired.** `CEF_decoders.xml` and `maltrail_decoders.xml` both defined a parent decoder named `CEF`. The first one loaded won, and its children extracted no fields, so the Maltrail severity rules 101341 to 101344 never matched. Rule 101340 (level 0) matched any CEF event, so every other vendor's CEF stopped there. The two decoders are now one, in `decoders/CEF_decoders.xml`. It decodes the CEF header (vendor, product, version, signature, name and severity) and the common extensions (source and destination address and port, user, action, and Maltrail's `trail` and `ref`). `maltrail_decoders.xml` is listed in `retired.txt`, so `deploy.sh` removes it from the manager. Rule 101340 now requires the product `Maltrail`, and the new file `rules/101345-cef_generic.xml` raises CEF events from other products by their own severity.
2. **Rules 942050 to 942052 were under the wrong parent.** These DLL and driver sideloading rules (msimg32.dll, rwdrv.sys and hlpdrv.sys) were children of 61644. This ruleset redefines 61644 as Sysmon Event 22 (DNS), so they could never see an image or driver load. 942050 is now under 61609 (Event 7, image loaded) and 942051 and 942052 under 61608 (Event 6, driver loaded). The exclusion in 942050 for the genuine msimg32.dll in System32 and SysWOW64 has also been corrected, because its single-backslash pattern did not match (see item 6).
3. **Rules 995817 and 995819 were not faulty.** The SOCFortress sync reported that these Chosen Brick DNS rules could not fire under 61644. That report was wrong: 61644 means Event 22 in this ruleset, and both rules fire on the DNS lookups they were written for. They now also list the stock Event 22 rule 61650 as a parent, with a comment explaining 61644.
4. **Three MITRE technique IDs were missing from Wazuh's database.** T1130 and T1086 have been revoked in ATT&CK and replaced by T1553.004 and T1059.001. T1685 is a newer ATT&CK number that the Wazuh 4.14 database does not yet contain. The Sysmon Event 1, 12, 13 and 14 rules, the PowerShell rules and the malware rules now use the replacements. Rule 995813 uses T1562.001, with a comment giving the newer number. Analysisd no longer logs a warning each time these rules fire.
5. **YARA alert descriptions had empty fields.** Rule 999901 printed `File ""` for plain scan results, because no decoder extracted the file name when the scanner printed no rule metadata. A new `YARA_child` decoder in `decoders/local_decoder.xml` now extracts it. Rule 200103 referred to `$(yara_rule)`, a field the SOCFortress decoder does not produce. It now prints the matching rule and the file (`YARA rule $(yara_info) matched $(file)`). Rule 999902 now spells its field `YARA.file_deleted`, as the decoder does. Analysisd does not distinguish case in field names, so this only tidies the rule.
6. **Windows path patterns with single backslashes could not match.** The Windows event channel decoder stores each backslash in `win.eventdata` fields twice (`C:\\Windows\\System32`). A PCRE2 pattern written `C:\\Windows\\System32` asks for one backslash between the names, so it never matched. Patterns that put a backslash only before the final name (`\\cmd\.exe$`) were unaffected. Thirty patterns had a single backslash between two names: 27 PCRE2 patterns in `101300-win_powershell_rules.xml`, `112101-MITRE_TECHNIQUES_FROM_SYSMON_EVENT13.xml`, `117631-Data_Loss_Prevention.xml` and `900000-cyber_defence_rules.xml`, and three OS_Regex patterns. The PCRE2 patterns now use `\\+`, which matches one backslash or two. The OS_Regex pattern in rule 900018 (enterprise root certificate exclusion) now uses `\\\\`, like the other alternatives in the same pattern. Rule 890022 contained the third pattern, a mistyped backslash; once that was corrected, 890022 was identical to rule 900025, so it has been removed. The Defender rule 135806 tests `win.system.message`, which keeps single backslashes, so it was already correct and is unchanged. This fault had disabled most of the OneDrive, Dell, Windows Admin Center and Windows Setup false-positive exclusions, the Chosen Brick staging-directory and Defender-exclusion rules, three data loss prevention rules and three PowerShell rules.
7. **Six false-positive overrides switched off the stock detections they were meant to tune.** Rules 61618, 61634, 61638, 61640, 91822 and 92055 had been replaced (`overwrite="yes"`) by level-0 copies that tested `data.win.eventdata.hashes` or `data.win.eventdata.path`. Inside analysisd these fields are named without the `data.` prefix, which exists only in `alerts.json`, so the copies never matched. An overwrite keeps the stock parent but replaces all of the stock conditions. Each of these six stock detections had therefore stopped firing for every process, not only for the known-good hashes. Their children stopped firing too, including the `Invoke-Command` exclusions 900066, 890100, 890109 and 990418 to 990420, and the false-positive list rules 999604 to 999606. The overrides have been removed, so the stock rules work as Wazuh ships them. The known-good hashes are now child rules 990450 to 990453 and 990455 at level 3, and the NinjaRMM path is child rule 990454 at level 0. Rules 990456 to 990459 keep ordinary launches of svchost, taskhost, dllhost and explorer visible at level 3. Without them, the stock level-0 rules 61619, 61635, 61639 and 61641 would end those launches with no alert.
8. **The Defender uplift rules tested a field with the same `data.` prefix.** Rules 800700 and 800701 tested `data.win.system.message`, so they never fired, and their descriptions referred to `data.` fields that analysisd cannot fill. They now test `win.system.message`, and the descriptions use `win.eventdata.categoryName` and `win.eventdata.threatName`.
9. **Rule 112146 had no parent.** The LSA notification package rule had no `if_sid`, so it was a top-level rule that Sysmon events never reached. It is now a child of 61615 (Event 13, registry value set), and it also needed the backslash fix in item 6.
10. **A stock rule took Run-key events before the Chosen Brick Run-key rules.** The stock rule 92300 (level 0) claims every Run-key change. Wazuh tries level-0 children first, so the Chosen Brick rules 995811 and 995812 under 61615 were never reached for Run-key events, which ended at 92302. Both rules now also list 92300 as a parent.
11. **The masquerading-binary rules 211230 and 211231 now also sit under the stock process rules.** When the stock svchost and dllhost rules (61618 and 61638) fire again, they take svchost.exe and dllhost.exe events before 211230 and 211231. The two masquerading rules are therefore also children of 61618 and 61619, and of 61638 and 61639. They still raise an alert for a system binary running from the wrong folder, whatever its parent process is.

12. **The Zeek Kerberoasting rules never loaded.** Rules 150100 and 150101 in `150000-zeek_sensor.xml` (RC4 Kerberos service tickets, and ten of them from one host within a minute) used IDs that Wazuh's own FireEye rules (`0780-fireeye_rules.xml`) already hold. Wazuh loads its own rules first and dropped both with only a warning, so Kerberoasting was never detected. They are now 150120 and 150121. `tools/check-duplicates.py` now also compares custom rule IDs with Wazuh's own ruleset (from `--stock DIR`, or `/var/ossec/ruleset/rules` when present), so a collision like this is reported before deployment. Once deployed, 150121 (level 10) raises Kerberoasting alerts for the first time on sensors that forward `kerberos.log`.

## Removed After Review

**Rule 101433** raised PowerShell `Invoke-Command` at level 10. Once the stock rule 91822 was restored at level 12, 91822 took these events first, so 101433 could no longer fire. 91822 and its children cover the same detection, and 101433 was removed on 2026-12-05. Script blocks that are also in the malicious-PowerShell list now reach 91822 rather than 101306 or 101308; all three are level 12.

**Rule 990420** suppressed the Azure Arc Windows Admin Center scripts under 91822. Rule 990418 suppresses every path under `C:\Packages\Plugins\Microsoft.` at the same level and matched first, so 990420 was removed on 2026-12-05.

## Testing

The branch and `main` were each loaded on a Wazuh 4.14 test manager, and `wazuh-analysisd -t` passed on both. `tools/check-duplicates.py` reports no duplicates.

Events were written by hand to look like real Sysmon, Microsoft Defender and PowerShell events, and were sent through the manager's event queue. Under `main`, eight of the rules above fired another rule or nothing. Under the branch, all eight fired as intended: 112146, 995811, 995812, 995815, 117796, 800700, 942050 and 990430. The NinjaRMM and OneDrive-svchost exclusions, which raised level-10 and level-13 alerts under `main`, produced no alert, as intended. The genuine msimg32.dll in System32 did not fire 942050. The Backblaze and Telegram DNS lookups fired 995817 and 995819 on both trees. A Defender exclusion written to the registry raised the correlation 995825 (level 14), because the Chosen Brick Run-key rule had fired on the same host moments earlier. A masquerading svchost.exe outside System32 fired 211230 on both trees.

Maltrail and other CEF lines were tested with `wazuh-logtest`. Maltrail severities 0, 1 and 2 fired 101341, 101342 and 101343, which had never fired before. A generic CEF product fired 101345, 101346 or 101347 according to its severity. UniFi CEF still reached 220000. All the expected fields were decoded. The YARA formats were tested the same way. A plain result and a result with metadata both fired 999901 with the file name, a deletion fired 999902, and the SOCFortress format fired 200103 with the rule and file.

Finally, 1,860 events were generated from the conditions of each changed rule and of every existing rule that shares a parent with one. Under the branch, 1,405 existing rules fired as before, and 11 existing rules fired that had not fired under `main`. Every other change of outcome had one of two causes. Most came from items 7 and 11: the stock rules 61618, 61634, 61638, 61640 and 92055 now take their processes from 100100, and the stock rule 91822 takes `Invoke-Command` from 101433. The rest involved correlation rules (995825 and the REVSTEALER correlation 136316), which fire on whichever matching events reach them first in the run.

# Fault Fixes on 2026-12-22

This section records three sets of faults fixed on 2026-12-22. All three were found during the review of the Wazuh blog that day and are listed as findings in [`WAZUH_BLOG_COVERAGE.md`](WAZUH_BLOG_COVERAGE.md#findings-about-the-existing-ruleset).

## Alerting Changes to Expect After Deployment

Events that the extortion-group rules were written for keep the level they have today but carry those rules' descriptions and groups. An archive written to `C:\Users\Public\n0n\` raises 136805 where it used to raise 117798, 117682 or 900104. `vssadmin delete shadows` raises 136817 (level 15) where it used to raise 133208, and 136807 (level 13) when the program path is quoted, where it used to raise 800002 (level 12). rclone copying data from cmd, PowerShell or Explorer raises 136818 (level 12) where it used to raise 117698.

Rule 117642 (data piped through netcat or socat, level 13) stops firing on commands whose name merely ends in "nc", such as `rclone sync` and `aws s3 sync` with a double-hyphen option. Those events now reach the rules written for them.

Six kinds of Sysmon event are recorded at level 3 for the first time: pipe creation tagged by the Sysmon configuration with one of six techniques (116101 to 116106), WMI consumer and binding events (109204 and 109205), file deletions that Sysmon archives (109206), clipboard changes (109207), and process tampering reported for a browser's own child processes (109208). Where the Sysmon configuration logs event 23, two data loss prevention rules also fire for the first time: 117693 (an archive deleted from a temporary folder, level 10) and 117694 (a secure deletion tool, level 12).

## Faults Fixed

1. **Older rules took the events of three extortion-group rules.** Wazuh gives an event to the matching rule of the highest level, and to the earlier file when levels are equal. Rule 136805 (level 12) lost archives written to the n0n staging folder to 117798 and 117682 (level 12, earlier file) and to stock rule 92212. It now also names those three rules as parents, so it is tried once any of them has matched. Rule 136807 (level 13) lost `vssadmin delete shadows` to 133208 (level 15), and 136814 (level 10) lost rclone to 117698 (level 12). Making them children of those rules would have lowered the level of the alert, so two rules were added instead: 136817 repeats 136807 below 133208 at level 15, and 136818 repeats 136814 below 117698 at level 12. The levels published in the article are unchanged.
2. **Rule 136807 missed a quoted program path.** Its pattern required white space directly after `vssadmin.exe` or `wmic.exe`, so `"C:\Windows\System32\vssadmin.exe" Delete Shadows` did not match. The pattern now allows the closing quote, as 136814 already did.
3. **Rule 117642 matched any word ending in "nc".** The pattern for `nc`, `ncat`, `nmap` and `socat` had no word boundary, so `rclone sync --transfers 16` raised a level 13 netcat alert and hid the rclone rules. A word boundary was added.
4. **Level 3 records below 61600 never fired.** The stock ruleset has a level 0 rule below 61600 for each Sysmon event, and level 0 rules are tried first. The records for events 20, 21, 23, 24 and 25 (109204 to 109208) hung from 61600, so the stock rule always took the event. Each now hangs from the stock rule for its event (61648, 61649, 61651, 61652 and 61653). The data loss prevention rules 117693 and 117694 hang from 109206 and had never fired for the same reason.
5. **The Sysmon event 17 technique rules hung from a rule that never matches.** Rules 116101 to 116106 hung from 61646, which this ruleset overwrites as an event 17 rule. Stock rule 61645 takes event 17 first, so 61646 never matched. The six rules now hang from 61645.
6. **Five blog rules fired only by an accident of load order.** Rules 137723, 137903, 139402 (DNS queries), 140000 (PsExec pipes) and 138202 (process tampering) hung from 61600. Testing showed that a rule of level 4 or more below 61600 is tried before the stock rules for events 17 to 26, while a level 3 rule is not. This appears to follow from the three overwritten rules in `109100-win_sysmon_new_events.xml`, which keep their place among the stock level 0 rules while carrying level 3. The five rules therefore depended on those overwrites staying as they are. They now hang from the rules that take their events: 61650 and 61644 for DNS queries, 61645, 61646 and 61647 for pipes, and 61653 for process tampering.
7. **Rule 138202 raised level 12 for every process tampering event.** Chromium browsers and Firefox replace the image of their own child processes as routine, and Sysmon reports each as event 25. The rule now leaves those events, when they come from the browser's own program in its Program Files folder, to the level 3 record 109208. Tampering reported for any other program, or for a browser binary anywhere else, still raises 138202.
8. **The `ldapadd` patterns of 700051 and 700052 could run for about 0.2 seconds.** Each pattern chained several open-ended wildcards. On a crafted argument string of about 12,000 characters PCRE2 worked through ten million steps, its limit, before giving up. The patterns now search for each part once, in order. The same strings take under a millisecond.

## Looked At and Not Changed

Rules 132600 (Admin By Request), 700137 (Tetragon) and 800001 (BlackSuit) had been reported as slow. That measurement used Python's regular expression engine on whole log lines. With the PCRE2 library that Wazuh uses, each takes under two milliseconds on input of up to 68,000 characters, so they were left as they are.

Rule 800202 (level 15) still takes Run values written under HKLM by a program before 136802 can name them. Its file loads after the extortion rules, so it cannot be named as a parent there.

The overwrite of 61646 still never matches, and 109211 (event 6) still never fires. The first is kept because removing it would bring back the stock rule for event 18 and disturb the working event 18 rules. The second is kept so that its ID is not reused; 121201 already records every driver load. No record was added for untagged pipe creation.

## Testing

All tests ran on Wazuh 4.14.11 with the public and private rulesets loaded. `wazuh-analysisd -t` gave no warnings, `tools/check-duplicates.py` found no duplicates and `tools/lint-rules.py` reported no new findings.

For the extortion rules, 223 Sysmon events were sent through the manager's event queue: every rule in the file, with several command forms, parent processes and writing programs for each. 221 were named by the file's rules. The other two are the HKLM Run values that 800202 keeps.

For the Sysmon rules, one plain event of each type from 1 to 29 was sent before and after the change. The only differences were the new level 3 records for events 20, 21, 23 and 24. A further 33 events checked each changed rule and its neighbours: the six tagged pipe events reached 116101 to 116106; Cobalt Strike, RoguePlanet and PsExec pipes still reached their own rules; DNS queries reached 137723, 139402, 137904 and 995819; tampering reported for Chrome, Edge, WebView2 and Firefox reached 109208, and for svchost, for Chrome run from a temporary folder and for nslookup reached 138202 and 136307; a scripted WMI consumer still reached stock rule 89502.

The new `ldapadd` patterns gave the same result as the old ones on 1,000,000 generated single-line argument strings, of which 97,625 matched. A line break inside the `-D`, `-w`, `-f` sequence can give a different result; Tetragon reports arguments on one line. Three real command lines still raised 700051 and 700052 through `wazuh-logtest`.

3,113 events built from the conditions of existing rules were run with and without these changes. Ten results changed, all of them the new records for events 20, 21, 23, 24 and 25. The client-application, identity, SaaS and web suites (1,537 events) pass, the 89-event regression set gives the same results as on `main`, and the 45 blog samples still reach their rules.

# Fault Fixes on 2026-12-23

These two faults were found while testing the IIS and ASP.NET rules in `rules/235300-iis_aspnet_attacks.xml`. Both had the same cause as the faults fixed the day before: another rule took the event first. They were missed then because the test events carried no `OriginalFileName` field, which real Sysmon process events always have and which several stock rules test.

## Alerting Changes to Expect After Deployment

A command shell started by the IIS worker process raises 145702 (level 12) where it used to raise 211233 (level 10), and its more specific children 145704 to 145707 (hidden or encoded PowerShell, machine-key theft, reconnaissance and downloads from an IIS-worker shell, levels 11 to 14) fire for the first time in that case.

A netsh command that turns off the host firewall, enables SMB1 or opens Network Discovery raises 136810 (level 10) for the first time. The form `netsh advfirewall set allprofiles state off` raises 136819 (level 12) where it used to raise 134005. The process rules for the n0n and The Gentlemen groups also fire for commands run over WMI, which they did not before.

## Faults Fixed

1. **Rule 145702 never fired for a shell started directly by the IIS worker.** The rule hung from stock rule 92052 (a command prompt started by an unusual process, level 4). Rule 211233 (a web or database service starting a shell or download tool, level 10) hangs from the stock process rule 61603 and matches the same event, and a level 10 rule is tried before a level 4 one. Rule 145702 now also hangs from 61603, with a condition that the process is `cmd.exe`, so its own level 12 puts it first. Its children 145704 to 145707 depended on it and were silent for the same reason.
2. **Four stock level 0 rules took process events before the extortion-group rules.** Stock rules 92025 (`reg.exe`), 92028 (PowerShell running a script), 92042 (`netsh`) and 92069 (any process started by `WmiPrvSE.exe`) are level 0 children of the Sysmon process rule and are tried first. A rule that names only 61603 as its parent never sees those events. Rule 136810 tests for netsh commands, so it had never fired, and none of the nine process rules in `136800-gentlemen_n0n_extortion.xml` fired for a command launched over WMI, which is a common way to run commands on another host. All nine now name the four stock rules as parents as well, in the way 211233 and other rules in this ruleset already do. Rule 136819 repeats 136810 below 134005 (level 12), which takes the `allprofiles` form first, and keeps that level.

## The Same Fault in the Other Process Detections

The check above found the same fault across the repository: 143 detections in 43 files hung from 61603, or from the `sysmon_event1` group, without naming the four stock rules. 138 of them were changed later on 2026-12-23 to `<if_sid>61603, 92025, 92028, 92042, 92069</if_sid>`. Their conditions and levels are untouched. Eleven of the 138 named the `sysmon_event1` group and now name the five rules instead, because a rule cannot have both forms: when both are present Wazuh uses `if_sid` alone.

Five were left as they are. 145700, 890016 and 890018 are level 1 and 2 rules that rely on the group to be tried below the level 3 records, and their events are not ones the four stock rules take. 200651 and 200665 name `sysmon_event1|sysmon_eid1_detections`, which already makes them children of all four.

After deployment, expect these detections to alert where they were silent before: on commands run over WMI (remote administration tools and some management agents work this way, as do attackers moving between hosts), on `reg.exe` and `netsh` commands, and on PowerShell command lines that name a script. Where a stock rule used to raise a general alert for such an event, usually 92029, 92041 or 92070 at level 6 to 10, the specific detection now takes its place at its own level. Exceptions in the private repository hang from the detections themselves, so they still apply.

`tools/lint-rules.py` now reports any process rule that leaves the four parents out.

Not changed: the 744 level 3 technique records in `100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml`, which would add a record for every such process. The same fault also exists for three other Sysmon events, where a stock level 0 rule takes part of the traffic: network connections (92101 for PowerShell over TCP and 92108 for port 3389; 15 detections), file creation (92216 for PowerShell writing a `.tmp` file; 87 detections) and registry values (92300 for Run keys; 53 detections).

## Testing

All tests ran on Wazuh 4.14.11 with the public and private rulesets loaded. Process events now carry `OriginalFileName`.

The 223 extortion-rule events from the day before were sent again with that field: 221 were named by the file's rules, and the other two are the HKLM Run values that 800202 keeps. Nine further events with `WmiPrvSE.exe` as the parent, covering scheduled tasks, shadow copy deletion, account creation, both netsh forms and rclone, all reached the extortion rules. A shell started by the IIS worker reached 145702.

For the 138 detections, 714 process events were generated from the rules' own conditions and sent through the manager before and after the change. 200 of them satisfied their rule, for 69 of the rules; the rest are limits of the generator, not of the rules. Each of the 200 was sent again as though launched over WMI, where the rule allows it (158 events). Before the change 9 of the 158 raised an alert, 3 of them from the intended rule. After it all 158 raised an alert, 156 from the intended rule and 2 from a rule of a higher level. Six events for netsh and for PowerShell naming a script moved from a general stock alert to the intended rule.

Sixteen events were also written by hand with realistic command lines. Of twelve that should alert, three raised nothing before the change and six raised only a level 6 stock alert; afterwards all twelve raised the intended detection, or a more specific one of a higher level, at levels 8 to 15. Four ordinary commands (Notepad started over WMI, a registry query, PowerShell running a script, `netsh interface show`) raised nothing before or after.

No existing result changed: of 3,113 events built from existing rules, one differed, and it was the ten-minute `ignore` period of correlation rule 136316, which fired normally when sent again after that period. The client-application, identity, SaaS and web suites (1,537 events) pass, the 89-event regression set gives the same results as on `main`, and the extortion, IIS and HAProxy tests above give the same results as before.

# Sysmon Technique Rules Reworked on 2026-12-23

The technique rules (`rules/*MITRE_TECHNIQUES_FROM_SYSMON_EVENT*.xml`) match the rule name that the endpoint's Sysmon configuration writes into an event, such as `technique_id=T1569.002,technique_name=Service Execution`. A rule for a name that no deployed configuration writes can never fire.

Every rule in the fourteen files was checked on two counts: can a Sysmon configuration in use here write the name it matches, and can the event reach the rule. Rules that failed either count were reworked where that gave a sound detection, and removed where it did not. 788 rules were removed, 19 were rewritten to read the command line instead of the rule name, and 339 remain in the thirteen technique files that are left.

## Which Configuration the Rules Must Work With

Neither repository records which Sysmon configuration the agents run, so it was read from the evidence:

- SOC tickets in Pulse (470 across fourteen clients) quote rule names in sysmon-modular's form, and name technique rules firing for process access, file creation and registry events (109102, 110109, 111103, 112120, 112122, 112143, 112155), plus the broad process names (100594, 100606). Every one matches a sysmon-modular name.
- No ticket names any of the 670 process rules that match SOCFortress names (100610 to 101283). They are level 13, so one firing would have raised a ticket.
- Upstream says the same: these rules are written for the SOCFortress Sysmon configuration, which a licensed CoPilot distributes, and SOCFortress's own install script deploys sysmon-modular instead.

The names were then checked against every revision of [sysmon-modular](https://github.com/olafhartong/sysmon-modular) (947 commits, 2018 to October 2026), not only the latest, because an endpoint may run an older copy. The result is in `tests/sysmon-modular-rule-names.txt`.

**Check before deploying.** In Graylog, search `rule_id:[100610 TO 101283]` over the longest period held. No results confirms that none of the removed process rules has fired. Any result means some endpoints run another configuration, and this change should wait.

## Alerting Changes to Expect After Deployment

- **Office applications starting other programs no longer raise level 12.** Rule 138100, imported from a Wazuh article on 2026-12-22, matched any process started by Word, Excel, PowerPoint, Outlook, Access, Publisher, OneNote or Lync: a browser opened from a link in an email, for example. It now needs the child to be `msdt.exe`, which is what the Follina exploit starts. 138101 (level 15, the exploit's command line) is unchanged.
- **The older Follina rules fire again.** 100506 to 100509 had been cut off by 138100 since 2026-12-22. They read sysmon-modular's names together with an Office parent, and the exceptions 900109 and 900110 hang from them.
- **New level 10 alerts** for two registry changes that were being recorded at level 3: the `mscfile\shell\open\command` hijack used to bypass UAC (112144), and a change to the LSA `Authentication Packages` value (112147). Both rules had no parent and had never fired.
- **PowerSploit command lines** (100522, level 10) are now also seen when PowerShell names a script file or is started over WMI.
- **DNS queries by Microsoft Defender for Endpoint are no longer recorded.** Exception 900074 was written for this and had never worked.
- **PowerShell script blocks that hold only `$global:?` are no longer recorded.** PowerShell writes one at every prompt. Exception 900026 was written for this and had not worked since the PowerShell rules were renumbered.
- **A new service whose path is correctly quoted** no longer raises "unquoted service path" (112150). It raises the general service-change alert 112155 at the same level.
- **No change** for any sysmon-modular name: the level 3 records, the level 10 broad names and the rules beneath them fire as before.

## Removed

| Rules | Count | Reason |
|---|---:|---|
| Event 1: 100575 and 100610-101283, except the nineteen rewritten below. Event 7: 106121-106126, 106128-106131. Events 12 to 14: 111147-111149, 112158-112169, 113141-113142 | 678 | The name is one only the SOCFortress Sysmon configuration writes. No revision of sysmon-modular has written it |
| Event 10: 109106-109112 | 7 | sysmon-modular writes the name for other event types, never for process access |
| 111150-111152, 112170-112172, 113143 | 7 | Children of the ETW autologger rules removed above. They could not be rewritten to read the registry key instead: sysmon-modular excludes `\Control\WMI\Autologger\`, so the events never arrive |
| Event 1: 100523-100574, 100576-100592 | 69 | Copies of the level 3 records beneath 100100. 100100 took the event first and its own child named it |
| Event 1: 100171-100187 | 17 | Level 3 records for names that 100593-100609 match at level 10. The level 10 rule took the event first |
| 100510 | 1 | Same condition as 100513, which is tried first |
| 100514 | 1 | Looked for a parent command line of `wmiprvse.exe -secured -Embedding`. Stock rule 92069 takes every process started by `WmiPrvSE.exe`. Giving it that rule as a parent would raise level 13 for every process started over WMI |
| 100521 | 1 | Same conditions as 138101, which is tried first |
| 111142 | 1 | Deleted VSS service key. 800023 matches the same event at level 12 without the user condition |
| 112152 | 1 | Service `ImagePath` set by PowerShell, `reg`, `cmd` or `sc`. 136001 matches every such event at level 12 |
| 112145 | 1 | Marked "test rule"; a looser copy of 112144 |
| 111145 | 1 | Any key under `\Explorer\FileExts`, level 10, with no parent. Given a parent it would alert whenever Explorer records a file type. The level 3 record for that name remains |
| 121101-121103 (the whole event 22 file) | 3 | Event 22 is recorded by the override of 61644 in `109100-win_sysmon_new_events.xml`, which is tried before 61650, so the rules beneath 61650 never saw one |

## Rewritten to Read the Command Line

The response rules in the private repository name 31 of the removed process rules as triggers, so on these endpoints those responses could never start. Nineteen are rewritten in `rules/100629-sysmon_process_detections.xml`. Each keeps its ID and technique, and now reads the process event itself, so it works with any Sysmon configuration that logs process creation. The conditions are our own, written from what each rule names. They stay at level 13, except 101056 and 101224, which are level 10 (the upstream level): both describe things administrators and installers also do, and at 13 they took events from rules that name a specific threat (136800 and 136809).

| Rule | Detects | Condition |
|---|---|---|
| 100629, 100658, 100678, 100700, 100763, 100889, 100904, 100920, 100943 | Mimikatz modules: pass-the-ticket, DCShadow, SID-history injection, pass-the-hash, silver ticket, certificate export, LSASS dump analysis, golden ticket, DCSync | The module command on the command line, such as `kerberos::ptt` or `lsadump::dcsync` |
| 100900 | `Invoke-Mimikatz` | The name on the command line |
| 100849 | Other Mimikatz credential modules | `lsadump::secrets`, `sekurlsa::logonpasswords`, `privilege::debug` and the like; tried after the rules above |
| 101039 | System Restore task disabled | `schtasks /change` on `SystemRestore\SR` with `/disable` |
| 101050 | Scheduled task named ExplorerSync | `schtasks /create /tn ExplorerSync` |
| 101053 | Guest added to Administrators | `net localgroup administrators guest /add` |
| 101056 | A user added to Administrators | `net localgroup administrators NAME /add` |
| 101204 | Netcat started | A program named `nc.exe`, `nc64.exe`, `ncat.exe` or `netcat.exe` |
| 101224 | Suspicious scheduled task | `schtasks /create` whose `/tr` program is under `\Users\`, `\AppData\`, `\ProgramData\` or `\Windows\Temp\` |
| 101233 | Scheduled task created by an Office application | `schtasks /create` whose parent is Word, Excel, PowerPoint, Outlook, Access, Publisher or OneNote |
| 101272 | Program redirected through App Paths | `reg add` beneath `CurrentVersion\App Paths\` |

Twelve were not rewritten:

| Rule | Reason |
|---|---|
| 100919 (ticket injection) | The command line is the same as for 100629 |
| 101044, 101045 (shadow copies deleted) | 136807, 133208 and 136817 already detect this from the command line |
| 101066 (PowerShell HTTP POST), 101197 (DNS C2 script) | 117703 and 117643 already detect these from the command line, at level 14 and 13 |
| 101114 (logging disabled with wevtutil) | 133201 already detects it |
| 101198 (telnet client), 101199 and 101280 (PowerShell and a remote access tool), 101202 (DNS over HTTPS beaconing), 101205 (PowerShell C2 scripts), 101232 (scheduled task from an XML file) | The name does not say what to match, and the obvious reading is routine: administrators test ports with telnet, and installers import task XML. Each would be a level 13 alert that also starts a response |

**These nineteen fire for the first time, and several start a response.** 101056 starts `revoke-new-admin`, 101053 `disable-new-account`, 101050, 101224 and 101233 `disable-scheduled-task`, 101039 `restore-security-settings`, and the Mimikatz rules and 101204 `kill-process`. A response acts only where the customer's policy says enforce. Expect 101056 when an administrator adds a local administrator with `net`, and 101224 when software schedules a task from `ProgramData`.

## Faults Fixed

1. **112144 and 112147 had no parent.** A Windows event is offered only to the descendants of stock rule 60000. Both now hang from 61615.
2. **100522 named the `sysmon_event1` group**, so it did not see the events the four stock level 0 rules take. It now names 61603 and those four, like the 138 rules changed earlier today.
3. **900074 hung from 121101**, which never fired. It now hangs from 61644.
4. **900026 hung from 100541.** That was the number of the PowerShell script-block record before it became 101306; in this repository 100541 was one of the 69 duplicate process rules, and a process event has no script-block field. It now hangs from 101306.
5. **138100 was too broad** (above).
6. **112150 matched quoted paths.** Its pattern for the service path was not anchored, so `"C:\Program Files\..."` matched as "without quotes". It is now anchored at the start.
7. **Twenty agentic AI DNS rules (211000 file) named 121101 as a parent.** The reference is removed; they still hang from 61650 and 61644.
8. **The Hive process rule 999033 listed 87 of the removed rules as parents.** They are taken out of its list.

## Looked At and Not Changed

- **100100 and 100593-100609 still name only 61603.** With the four stock level 0 rules as parents, 100100 would record every `reg.exe`, `netsh`, PowerShell script and WMI-launched process and wake the rules beneath it: on the test manager a scheduled task running a script then raised level 10 (100503), and a management agent running a script with `-ExecutionPolicy Bypass` raised level 13 (100502). 100604 would raise level 10 for every `reg.exe` run, because sysmon-modular tags them all "Query Registry".
- **The seventeen broad names at level 10** (100593-100609) are upstream's level 7 rules. Some are routine: sysmon-modular gives "Masquerading" to any program run from a temporary folder. Their levels are not changed here.
- **The level 10 and 13 rules beneath 100100** (100502 to 100520) are tried only when no rule above level 3 claims the event. Moving them up would put them ahead of more specific rules.
- **144906** (`rules/144900-windows_ransomware_protection.xml`) asks a process event for a registry field and cannot fire. It is a Wazuh article's rule and outside these files.
- **The Hive parent lists** have not been rebuilt since the rules added on 2026-12-22 and 2026-12-23. `tools/hive-parents.py` reports the parents not yet listed; rebuilding needs 999031 split in two, because its list would pass Wazuh's length limit.

## Kept From Recurring

`tools/lint-rules.py` has two new checks. `sysmon-rule-name` fails a technique rule whose name is not in `tests/sysmon-modular-rule-names.txt`; on the previous commit it reports 704 rules. `windows-rule-without-parent` fails a rule that reads a `win.*` field and names no parent; on the previous commit it reports five (101276, 111145, 112144, 112145 and 112147). `tools/sysmon-modular-names.py` rebuilds the list from a clone of sysmon-modular.

## Testing

On a Wazuh 4.14.11 manager with the public and private rulesets loaded. The configuration test exits 0 with no warnings, and no rule in either repository refers to a removed rule.

One event was built from its own conditions for each of the 338 remaining rules that match a single event (the other is the correlation 102502). Before the change 329 raised their own rule; afterwards 334 do. The other four are as designed: 100506 is replaced by its exception 900110, 109113 is a level 1 exception, 110118 gives way to 800035 at level 12, and 112150 hands an unquoted `.exe` path to 136000.

Twenty-one events were written by hand: Outlook opening a link in Edge (138100 at level 12 before, the level 3 record after), Word starting `msdt.exe` with the exploit's arguments (138101 at level 15 before and after), the two registry changes (level 3 before, 112144 and 112147 at level 10 after), a PowerSploit command from a script file and over WMI (117648 at level 8 before, 100522 at level 10 after), a Defender for Endpoint DNS query (recorded before, not after), a quoted and an unquoted service path, and controls for the sysmon-modular names, which gave the same result before and after.

Each of the nineteen rewritten rules was sent a realistic command line without any rule name. Before the change the Mimikatz commands raised only the general rule 117645 at level 12 (117699 for one), and the other eight raised a level 3 record or a stock rule. Afterwards all nineteen raise their own rule. Seven further positives pass (through `net1.exe`, over WMI, a quoted group name, `ncat.exe`, a task in `AppData`, a PowerShell script, `reg.exe`), and eight controls raise none of the nineteen: listing a group, adding to another group, a task in `Program Files`, disabling another task, `schtasks /query`, `reg add` elsewhere, a program named `func.exe`, and a file name that contains a module name.

A PowerShell script block holding `$global:?` raised 101306 before and nothing afterwards; an ordinary script block is unchanged.

Regression: of 3,113 events built from existing rules, 683 give a different result. 680 are events that carried a removed or rewritten rule's name and nothing else, and now fall to the level 3 record (661), a stock rule (6) or nothing (13). Two are generic Office child processes that 138100 no longer claims, and one is the ten-minute `ignore` timer of correlation rule 136316. The EDR, identity, client-application, SaaS and web suites (1,537 events) pass, the 89-event regression set matches `main`, and the extortion (221 of 223), IIS (50 of 50, and 26 samples), HAProxy (17) and Cisco ASA (11) tests are unchanged.

In the private repository, `tools/build-ar-triggers.py --check` passes after its own change: the response lists drop the twelve triggers that are gone, and take 133201 in place of 101114 and 136807, 133208 and 136817 in place of 101044 and 101045.

# Sysmon DNS Rules That Could Not Fire, Fixed on 2026-12-23

Found during acceptance testing of the agent responses in the private repository.

## The Fault

`rules/109100-win_sysmon_new_events.xml` overwrites stock rule 61644 so that it records Sysmon event 22 (DNS query) at level 3. An overwritten rule keeps the place the original had, and 61644 comes before 61650, the stock rule for event 22. Every DNS query therefore goes to 61644, and 61650 never receives one.

Seven rules named 61650 alone, so none of them had ever fired: 117688 to 117691 (data loss prevention), 133509 (Rhadamanthys), 142007 (njRAT) and 800025 (Brain Cipher). The correlation 117692, which counts 117689, could not fire either. The other 26 DNS rules in this repository already named both parents.

## The Fix

All seven now name `<if_sid>61650, 61644</if_sid>`.

Three of them were also changed, because once reachable they did not do what they say:

- **800025** matched any `.exe` that looks up `_ldap._tcp.dc._msdcs.<domain>`. `lsass.exe` makes that lookup on every domain member, so the rule would have raised level 12 across every Active Directory estate. The program must now run from a folder users can write to (`\Users\`, `\ProgramData\`, `\Temp\`, `\Windows\Temp\`, `\PerfLogs\`).
- **117690** looked for `.onion.`, `.i2p.`, `.bit.` and `.bazar.` with a dot after each. Sysmon writes a name without a final dot, so `name.onion` did not match and `www.bit.ly` did. The endings are now matched at the end of the name, and `.onion` also before a gateway's domain (`name.onion.ws`).
- **142007** matches any program run from `AppData\Local\Temp` that looks up any name, which installers and updaters do constantly. It is now level 6, was 12. Its `ignore="600"` already limits it to one alert in ten minutes on each manager.

## Alerting Changes to Expect After Deployment

These alerts are new. None has been seen on the cluster before, so their volume there is not known.

- **117688, level 10**: any program, browsers included, looking up pastebin.com, transfer.sh, file.io, anonfiles.com, gofile.io, catbox.moe, pixeldrain.com, wetransfer.com or sendspace.com. Expect it wherever staff use WeTransfer.
- **117689, level 12**: a name whose first label is 30 or more letters and digits. **117692, level 14**: a hundred of those in a minute. Some security and content-delivery products use long labels for their own lookups; if one is in use on an estate, it will need an exception beneath 117689.
- **117690, level 13**: `.onion`, `.i2p`, `.bit` and `.bazar` names.
- **117691, level 10**: every DNS query made by rclone, MEGAsync, MEGAcmd, gdrive, Telegram or Discord. Where Telegram or Discord desktop is in ordinary use this will be frequent.
- **133509, level 12**: the Rhadamanthys loader path with a failed lookup. Specific.
- **142007, level 6** and **800025, level 12**, as above.

## Kept From Recurring

`tools/lint-rules.py` has a new check, `sysmon-dns-parents`, for a rule that names 61650 without 61644. On the previous commit it reports the seven.

## Testing

On a Wazuh 4.14.11 manager with the public and private rulesets loaded; the configuration test exits 0 with no warnings.

Fourteen DNS query events were sent before the change, with the parents alone, and with the three further changes.

| Event | Before | Parents only | Final |
|---|---|---|---|
| Browser looks up wetransfer.com | 61644 (3) | 117688 (10) | 117688 (10) |
| Program queries a 40-character label | 61644 (3) | 117689 (12) | 117689 (12) |
| A `.onion` name | 61644 (3) | 117689 (12) | 117690 (13) |
| `.onion` through a gateway | 61644 (3) | 117690 (13) | 117690 (13) |
| `www.bit.ly` | 61644 (3) | 117690 (13) | 61644 (3) |
| Discord desktop looks up discord.com | 61644 (3) | 117691 (10) | 117691 (10) |
| Rhadamanthys loader, failed lookup | 61644 (3) | 133509 (12) | 133509 (12) |
| Program in `AppData\Local\Temp` looks up a name | 61644 (3) | 142007 (12) | 142007 (6) |
| Program in Downloads locates domain controllers | 61644 (3) | 800025 (12) | 800025 (12) |
| `lsass.exe` locates domain controllers | 61644 (3) | 800025 (12) | 61644 (3) |
| Outlook locates domain controllers, ordinary lookup | 61644 (3) | 61644 (3) | 61644 (3) |
| Defender for Endpoint lookup | none | none | none |
| Agentic AI marker domain | 211001 (12) | 211001 (12) | 211001 (12) |

A burst of 105 long-label queries raised 61644 for each before, and 117689 with one 117692 afterwards.

Of 3,113 events built from existing rules, four give a different result: the events for 117688 to 117691, which now raise those rules. No rule in the private repository names 61650 alone.
