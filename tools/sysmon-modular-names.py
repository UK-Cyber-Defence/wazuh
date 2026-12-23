#!/usr/bin/env python3
"""
UK Cyber Defence - list the rule names sysmon-modular gives Sysmon events.

Usage:  python3 -I tools/sysmon-modular-names.py SYSMON_MODULAR_CLONE > tests/sysmon-modular-rule-names.txt

The technique rules (rules/*MITRE_TECHNIQUES_FROM_SYSMON_EVENT*.xml) match the
RuleName that the endpoint's Sysmon configuration writes into an event. A rule
for a name no configuration writes can never fire. This tool reads a full
clone of https://github.com/olafhartong/sysmon-modular (MIT) and prints every
name that any revision of it has given each event type, one "EVENT<tab>NAME"
per line. tools/lint-rules.py checks the technique rules against that file.

Every revision is read, not only the latest, because an endpoint may run an
older configuration. Standard library only; nothing in the clone is executed
(git is run to read its objects).
"""
import collections
import html
import re
import subprocess
import sys

# Sysmon configuration section -> the event IDs it filters
SECTIONS = {
    "ProcessCreate": [1], "FileCreateTime": [2], "NetworkConnect": [3], "ProcessTerminate": [5],
    "DriverLoad": [6], "ImageLoad": [7], "CreateRemoteThread": [8], "RawAccessRead": [9],
    "ProcessAccess": [10], "FileCreate": [11], "RegistryEvent": [12, 13, 14],
    "FileCreateStreamHash": [15], "PipeEvent": [17, 18], "WmiEvent": [19, 20, 21], "DnsQuery": [22],
    "FileDelete": [23], "ClipboardChange": [24], "ProcessTampering": [25], "FileDeleteDetected": [26],
    "FileBlockExecutable": [27], "FileBlockShredding": [28], "FileExecutableDetected": [29],
}
NAME = re.compile(r"""\bname\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def names(text, out):
    for section, events in SECTIONS.items():
        for body in re.findall(r"<%s\b[^>]*>(.*?)</%s>" % (section, section), text, re.S):
            for a, b in NAME.findall(body):
                name = html.unescape(a or b).strip()
                if name:
                    for event in events:
                        out[event].add(name)


def main(clone):
    git = ["git", "-C", clone]
    objects = subprocess.run(git + ["rev-list", "--all", "--objects"], capture_output=True, text=True, check=True).stdout
    blobs = [line.split(" ", 1)[0] for line in objects.splitlines() if line.lower().endswith(".xml")]
    out = collections.defaultdict(set)
    cat = subprocess.Popen(git + ["cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    for sha in blobs:
        cat.stdin.write((sha + "\n").encode())
        cat.stdin.flush()
        size = int(cat.stdout.readline().split()[2])
        names(cat.stdout.read(size).decode("utf-8", "replace"), out)
        cat.stdout.read(1)
    cat.stdin.close()
    head = subprocess.run(git + ["log", "-1", "--format=%h %ad", "--date=short"], capture_output=True, text=True).stdout.strip()
    print("# Rule names sysmon-modular gives Sysmon events, by event ID: every name any revision has used.")
    print("# Source: https://github.com/olafhartong/sysmon-modular (MIT licence, Olaf Hartong and contributors), up to commit %s." % head)
    print("# Written by tools/sysmon-modular-names.py; read by tools/lint-rules.py. Do not edit by hand.")
    for event in sorted(out):
        for name in sorted(out[event]):
            print("%d\t%s" % (event, name))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
