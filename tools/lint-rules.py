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
}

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


def main(repos):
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
