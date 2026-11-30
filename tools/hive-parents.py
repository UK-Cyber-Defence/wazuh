#!/usr/bin/env python3
"""
UK Cyber Defence - Hive indicator rules: parent list builder and check.

Usage:
    python3 tools/hive-parents.py [--write] [--ruleset DIR] [REPO_DIR ...]

A Wazuh child rule that matches replaces its parent's alert. A Hive rule
attached by group (if_group) would therefore turn, for example, a level 10
SSH brute-force alert from a listed address into a level 7 Hive alert. To
prevent that, each Hive rule names its parents explicitly in <if_sid>, and
only parents whose level is at or below the Hive rule's own level are listed.
A Hive match can raise severity or add context; it never lowers it.

The same applies to correlation. Wazuh frequency rules count only events whose
final alert came from the rule (if_matched_sid) or group (if_matched_group)
they watch. A parent is therefore not used if a frequency rule that counts it
(by ID, or by a group the Hive rule does not carry) alerts above the Hive
rule's level, so brute-force and similar correlations still fire for listed
addresses. A Hive rule at or above the correlation's level is used, because
every matching event is already raised to that level.

Each such rule carries a marker comment naming the groups its parents are
drawn from, using the same alternation as if_group:

    <!-- hive-parents: authentication_failed|authentication_failures -->
    <if_sid>...</if_sid>

This tool reads the Wazuh default ruleset (default /var/ossec/ruleset/rules)
and the rules/ folder of each REPO_DIR (default: this repository), in the
order Wazuh loads them (by file name), and works out the eligible parents.

Without --write it checks the Hive file and exits non-zero if any listed
parent has a higher level than the Hive rule (a downgrade) or is missing from
the ruleset. Parents that are eligible but not yet listed are reported as
notes. With --write it rewrites each marked <if_sid> line in place.

Run it after changing rules, or after a Wazuh upgrade, then commit the result.
Standard library only; nothing is executed from the files it reads.
"""
import argparse
import glob
import os
import re
import sys

HIVE_FILE = '999000-hive_indicators.xml'
MAX_IF_SID = 2000   # wazuh-analysisd rejects XML values of 2048 characters or more (error 1104)
COMMENT = re.compile(r'<!--.*?-->', re.S)
GROUP_HEAD = re.compile(r'<group\s+name="([^"]*)"\s*>')
RULE = re.compile(r'<rule\b([^>]*)>(.*?)</rule>', re.S)
MARKER = re.compile(r'(<!--\s*hive-parents:\s*([^\s>]+)\s*-->\s*\n\s*<if_sid>)([^<]*)(</if_sid>)')


def attr(attrs, key):
    m = re.search(r'\b%s="([^"]*)"' % key, attrs)
    return m.group(1) if m else None


def load(paths):
    """Return {id: rule}, load order (last definition wins, as with overwrite="yes"),
    the rule IDs that frequency rules count (if_matched_sid) and the group patterns
    they count (if_matched_group), ignoring the Hive file itself."""
    rules, order, matched_sids, matched_groups = {}, [], {}, {}
    files = sorted((os.path.basename(p), p) for p in paths)
    for name, path in files:
        with open(path, encoding='utf-8', errors='replace') as fh:
            text = COMMENT.sub('', fh.read())
        if name != HIVE_FILE:
            # Correlation rules, with the highest level of any rule counting each ID or group.
            for attrs, body in RULE.findall(text):
                lvl = int(attr(attrs, 'level') or 0)
                for x in re.findall(r'<if_matched_sid>([^<]*)</if_matched_sid>', body):
                    for v in re.split(r'[,\s]+', x):
                        if v:
                            matched_sids[v] = max(lvl, matched_sids.get(v, 0))
                for x in re.findall(r'<if_matched_group>([^<]*)</if_matched_group>', body):
                    for v in x.strip().split('|'):
                        if v:
                            matched_groups[v] = max(lvl, matched_groups.get(v, 0))
        heads = list(GROUP_HEAD.finditer(text))
        for k, head in enumerate(heads):
            end = heads[k + 1].start() if k + 1 < len(heads) else len(text)
            for attrs, body in RULE.findall(text[head.end():end]):
                rid = attr(attrs, 'id')
                if not rid:
                    continue
                inner = ''.join(g if g.endswith(',') else g + ','
                                for g in (x.strip() for x in re.findall(r'<group>(.*?)</group>', body, re.S)))
                if rid not in rules:
                    order.append(rid)
                rules[rid] = {'id': rid, 'level': int(attr(attrs, 'level') or 0),
                              'groups': head.group(1) + inner, 'file': name}
    return rules, order, matched_sids, matched_groups


def feeds_correlation(parent, hive_groups, hive_level, matched_sids, matched_groups):
    """True if moving this parent's events to a Hive rule would hide them from a
    frequency rule that alerts above the Hive rule's level: one counting the
    parent by ID, or by a group the Hive rule does not carry."""
    if matched_sids.get(parent['id'], 0) > hive_level:
        return True
    return any(g in parent['groups'] and g not in hive_groups and lvl > hive_level
               for g, lvl in matched_groups.items())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('repos', nargs='*', default=[os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')])
    ap.add_argument('--ruleset', default='/var/ossec/ruleset/rules', help='Wazuh default ruleset directory')
    ap.add_argument('--write', action='store_true', help='rewrite the <if_sid> lists in the Hive file')
    args = ap.parse_args()

    if not os.path.isdir(args.ruleset):
        sys.exit(f'default ruleset not found at {args.ruleset} (use --ruleset)')
    hive_path = None
    paths = glob.glob(os.path.join(args.ruleset, '*.xml'))
    for repo in args.repos:
        for p in glob.glob(os.path.join(repo, 'rules', '*.xml')):
            paths.append(p)
            if os.path.basename(p) == HIVE_FILE:
                hive_path = p
    if not hive_path:
        sys.exit(f'{HIVE_FILE} not found in {args.repos}')

    rules, order, matched_sids, matched_groups = load(paths)
    position = {rid: i for i, rid in enumerate(order)}
    with open(hive_path, encoding='utf-8') as fh:
        hive_text = fh.read()

    # Rules defined in the Hive file, with their levels, in file order.
    hive_rules = {attr(a, 'id'): int(attr(a, 'level') or 0) for a, _ in RULE.findall(COMMENT.sub('', hive_text))}
    hive_groups = {r: rules[r]['groups'] for r in hive_rules if r in rules}
    first_hive = min(position[r] for r in hive_rules if r in position)

    problems, notes, count = [], [], 0

    def rebuild(match):
        nonlocal count
        count += 1
        prefix, pattern, current, suffix = match.groups()
        # Identify the rule this marker sits in.
        rid = attr(RULE_START.findall(hive_text[:match.start()])[-1], 'id')
        level = hive_rules[rid]
        alternatives = [p for p in pattern.split('|') if p]
        candidates = [r for r in order[:first_hive]
                      if r not in hive_rules and any(a in rules[r]['groups'] for a in alternatives)]
        correlated = [r for r in candidates
                      if feeds_correlation(rules[r], hive_groups[rid], level, matched_sids, matched_groups)]
        eligible = [r for r in candidates if rules[r]['level'] <= level and r not in correlated]
        listed = [s for s in re.split(r'[,\s]+', current) if s]
        missing = [r for r in eligible if r not in listed]
        if missing:
            notes.append(f'{rid}: {len(missing)} eligible parent(s) not listed: {", ".join(missing[:12])}{" ..." if len(missing) > 12 else ""}')
        higher = sum(1 for r in candidates if rules[r]['level'] > level)
        print(f'{rid}  level {level:>2}  parents {len(eligible):>4}  left alone: higher level {higher:>3}, '
              f'feeds a correlation {len(correlated):>3}  groups {pattern}')
        return prefix + ','.join(eligible) + suffix

    RULE_START = re.compile(r'<rule\b([^>]*)>')
    new_text = MARKER.sub(rebuild, hive_text)

    # Check every <if_sid> in the Hive file, generated or written by hand.
    target = new_text if args.write else hive_text
    for attrs, body in RULE.findall(COMMENT.sub('', target)):
        rid, level = attr(attrs, 'id'), int(attr(attrs, 'level') or 0)
        for sids in re.findall(r'<if_sid>([^<]*)</if_sid>', body):
            if len(sids) > MAX_IF_SID:
                problems.append(f'{rid}: <if_sid> is {len(sids)} characters; Wazuh rejects more than 2047 '
                                f'(limit here {MAX_IF_SID}). Split the rule into two, each with its own marker')
            if '\n' in sids:
                problems.append(f'{rid}: <if_sid> spans lines; Wazuh ignores the whole rule')
            listed = [x for x in re.split(r'[,\s]+', sids) if x]
            if not listed:
                problems.append(f'{rid}: <if_sid> is empty')
            for x in listed:
                if x not in rules:
                    problems.append(f'{rid}: parent {x} is not in the ruleset')
                elif rules[x]['level'] > level:
                    problems.append(f'{rid} (level {level}): parent {x} is level {rules[x]["level"]} - a match would lower its severity')
                elif feeds_correlation(rules[x], rules[rid]['groups'], level, matched_sids, matched_groups):
                    problems.append(f'{rid} (level {level}): parent {x} feeds a higher-level frequency rule - a match would hide it from that correlation')

    if args.write:
        for p in problems:
            print('PROBLEM: ' + p)
        if new_text != hive_text:
            with open(hive_path, 'w', encoding='utf-8') as fh:
                fh.write(new_text)
            print(f'rewrote {count} parent lists in {hive_path}')
        else:
            print('parent lists already current')
        return 1 if problems else 0

    for n in notes:
        print('note: ' + n)
    for p in problems:
        print('PROBLEM: ' + p)
    if problems:
        return 1
    print('no Hive rule can lower the severity of an existing alert or hide an event from a correlation')
    return 0


if __name__ == '__main__':
    sys.exit(main())
