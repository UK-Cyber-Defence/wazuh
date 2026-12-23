#!/usr/bin/env python3
"""
UK Cyber Defence - Wazuh rule lint.

Usage:  python3 tools/lint-rules.py [REPO_DIR ...]

Finds rules that load without an error but can never fire, or that the
manager rejects, from facts about the Wazuh 4.x rule engine:

  frequency-over-level-0
      A frequency rule (if_matched_sid) whose counted rule is level 0. The
      engine does not keep level-0 matches, so the count never rises. Give
      the counted rule level 1 (matched and counted, not stored).

  pcre-without-type
      A <field>, <match>, <regex> or similar pattern that uses PCRE-only
      syntax, such as (?: ) or (?i), without type="pcre2". Wazuh's default
      regex engine rejects it and the manager will not load the file.

  sysmon-process-parents
      A rule for Sysmon process creation (event 1) that names stock rule 61603
      or the sysmon_event1 group as its parent, without the four stock level 0
      rules 92025 (reg.exe), 92028 (PowerShell running a script), 92042
      (netsh) and 92069 (a process started by WmiPrvSE.exe). Level 0 rules
      are tried first, so those four take such events and the rule never sees
      them. Write <if_sid>61603, 92025, 92028, 92042, 92069</if_sid>. A rule
      that names sysmon_event1|sysmon_eid1_detections as its group is already
      a child of all four.

  sysmon-dns-parents
      A rule that names 61650 (Sysmon event 22, DNS query) by if_sid without
      61644. rules/109100-win_sysmon_new_events.xml overwrites 61644 to record
      event 22, and an overwritten rule keeps its place, ahead of 61650. Every
      DNS query therefore goes to 61644 and a rule beneath 61650 alone never
      sees one. Name both: <if_sid>61650, 61644</if_sid>.

  sysmon-rule-name
      A rule in a *MITRE_TECHNIQUES_FROM_SYSMON_EVENT<n>* file that matches an
      exact Sysmon RuleName which no revision of sysmon-modular has given that
      event (tests/sysmon-modular-rule-names.txt). The name comes from the
      endpoint's Sysmon configuration; a rule for a name no configuration
      writes never fires. Refresh the list with tools/sysmon-modular-names.py.

  windows-rule-without-parent
      A rule that reads a win.* field and names no parent. A Windows event
      enters the rule tree at stock rule 60000 and is only offered to that
      rule's descendants, so a rule with no parent never sees one.

Whether a file parses at all is not checked here: Wazuh's own parser is more
lenient than XML (it accepts a bare & in a description), so the manager's
configuration test in tests/manager-test.sh is the authority on that.

It exits non-zero when it finds any that are not listed in KNOWN below.
KNOWN holds the findings that existed when the check was introduced, so that
the check can guard new rules at once; remove an entry when its rule is fixed.
Standard library only; nothing is executed from the files it reads.
"""
import glob
import os
import re
import sys

# (check, rule id) pairs that predate this check. Each is a real defect.
KNOWN = {
    ("frequency-over-level-0", "100039"),
    ("frequency-over-level-0", "117777"),
    ("frequency-over-level-0", "117778"),
    ("frequency-over-level-0", "117783"),
    ("frequency-over-level-0", "701010"),
    ("frequency-over-level-0", "701011"),
    # Low-level rules that rely on the sysmon_event1 group to be tried below the level 3 records,
    # and whose events the four stock rules do not take (see FAULT_FIXES.md, 2026-12-23).
    ("sysmon-process-parents", "145700"),
    ("sysmon-process-parents", "890016"),
    ("sysmon-process-parents", "890018"),
}

# File left out of sysmon-process-parents: the process record 100100 and the broad technique names
# 100593-100609 name only 61603 on purpose. With the four stock rules as parents they would record
# every reg, netsh, PowerShell script and WMI-launched process, and raise level 10 for every reg.exe
# run that sysmon-modular tags "Query Registry" (see the file's header and FAULT_FIXES.md, 2026-12-23).
PROCESS_PARENTS_EXEMPT = {"100100-MITRE_TECHNIQUES_FROM_SYSMON_EVENT1.xml"}
PROCESS_L0_PARENTS = ("92025", "92028", "92042", "92069")

TECHNIQUE_FILE = re.compile(r"MITRE_TECHNIQUES_FROM_SYSMON_EVENT(\d+)")
RULE_NAME = re.compile(r'<field name="win\.eventdata\.rulename"[^>]*>\^(.*?)\$</field>', re.I | re.S)
NAMES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "sysmon-modular-rule-names.txt")
PARENT = re.compile(r"<(if_sid|if_group|if_matched_sid|if_matched_group|decoded_as|category)>")

COMMENT = re.compile(r"<!--.*?-->", re.S)
RULE = re.compile(r"<rule\b([^>]*)>(.*?)</rule>", re.S)
ATTR = re.compile(r'(\w+)\s*=\s*"([^"]*)"')
PATTERN_TAGS = ("field", "match", "regex", "url", "user", "srcip", "dstip", "action", "id",
                "program_name", "hostname", "data", "extra_data", "status", "system_name",
                "protocol", "location", "srcport", "dstport", "srcgeoip", "dstgeoip")
PATTERN = re.compile(r"<(%s)\b([^>]*)>(.*?)</\1>" % "|".join(PATTERN_TAGS), re.S)
PCRE_ONLY = re.compile(r"\(\?[:=!<iPmsx]")


def rule_files(repo):
    return sorted(glob.glob(os.path.join(repo, "rules", "*.xml")))


def sysmon_names():
    names = set()          # (event, name)
    if os.path.exists(NAMES_FILE):
        for line in open(NAMES_FILE, encoding="utf-8"):
            if "\t" in line and not line.startswith("#"):
                event, name = line.rstrip("\n").split("\t", 1)
                names.add((event, name))
    return names


def literal(pattern):
    """The text an exact OS_Regex pattern matches: entities and backslash escapes removed."""
    for entity, char in (("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"')):
        pattern = pattern.replace(entity, char)
    return re.sub(r"\\(.)", r"\1", pattern)


def main(repos):
    known_names = sysmon_names()
    findings = []          # (check, rule id, file, message)
    rules = {}             # id -> (level, file)
    counted = []           # (rule id, counted ids, file)

    for repo in repos:
        for path in rule_files(repo):
            raw = open(path, encoding="utf-8", errors="replace").read()
            text = COMMENT.sub("", raw)
            for attrs, body in RULE.findall(text):
                a = dict(ATTR.findall(attrs))
                rid = a.get("id", "?")
                if a.get("overwrite") != "yes" or rid not in rules:
                    rules[rid] = (a.get("level", ""), path)
                m = re.search(r"<if_matched_sid>([^<]*)</if_matched_sid>", body)
                if m and "frequency" in a:
                    counted.append((rid, [s.strip() for s in m.group(1).split(",") if s.strip()], path))
                if os.path.basename(path) not in PROCESS_PARENTS_EXEMPT:
                    sids = [x.strip() for t in re.findall(r"<if_sid>([^<]*)</if_sid>", body) for x in t.split(",")]
                    groups = [x.strip() for t in re.findall(r"<if_group>([^<]*)</if_group>", body)
                              for x in re.split(r"[|,]", t)]
                    by_sid = "61603" in sids
                    by_group = "sysmon_event1" in groups and "sysmon_eid1_detections" not in groups and not sids
                    if (by_sid or by_group) and not all(x in sids for x in PROCESS_L0_PARENTS):
                        findings.append(("sysmon-process-parents", rid, path,
                                         "hangs from the Sysmon process rule without stock rules 92025, 92028, 92042 and 92069"))
                parents = [x.strip() for t in re.findall(r"<if_sid>([^<]*)</if_sid>", body) for x in t.split(",")]
                if "61650" in parents and "61644" not in parents:
                    findings.append(("sysmon-dns-parents", rid, path,
                                     "names 61650 without 61644, which takes every Sysmon DNS query first"))
                event = TECHNIQUE_FILE.search(os.path.basename(path))
                if event and known_names:
                    for name in RULE_NAME.findall(body):
                        if (event.group(1), literal(name)) not in known_names:
                            findings.append(("sysmon-rule-name", rid, path,
                                             "no sysmon-modular revision gives event %s the rule name: %s"
                                             % (event.group(1), literal(name)[:80])))
                if 'name="win.' in body and not PARENT.search(body) and a.get("overwrite") != "yes":
                    findings.append(("windows-rule-without-parent", rid, path,
                                     "reads a win.* field but names no parent, so no Windows event reaches it"))
                for tag, tattrs, value in PATTERN.findall(body):
                    if PCRE_ONLY.search(value) and 'type="pcre2"' not in tattrs.replace("'", '"'):
                        findings.append(("pcre-without-type", rid, path,
                                         "<%s> uses PCRE syntax without type=\"pcre2\": %s" % (tag, value.strip()[:70])))

    for rid, parents, path in counted:
        for parent in parents:
            if parent in rules and rules[parent][0] == "0":
                findings.append(("frequency-over-level-0", rid, path,
                                 "counts rule %s, which is level 0 and so is never counted" % parent))

    new = [f for f in findings if (f[0], f[1]) not in KNOWN]
    known = [f for f in findings if (f[0], f[1]) in KNOWN]
    stale = sorted(KNOWN - {(f[0], f[1]) for f in findings})

    for label, items in (("known", known), ("NEW", new)):
        for check, rid, path, msg in sorted(items):
            print("%-5s %-24s rule %-7s %s: %s" % (label, check, rid, os.path.relpath(path), msg))
    for check, rid in stale:
        print("stale entry in KNOWN (the rule is fixed or gone, remove it): %s %s" % (check, rid))

    print("%d rule(s) in %d file(s) checked: %d new finding(s), %d known, %d stale KNOWN entr%s"
          % (len(rules), sum(len(rule_files(r)) for r in repos), len(new), len(known), len(stale),
             "y" if len(stale) == 1 else "ies"))
    return 1 if new or stale else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["."]))
