#!/usr/bin/env python3
"""
UK Cyber Defence - Wazuh ruleset duplicate check.

Usage:  python3 tools/check-duplicates.py [--stock DIR] [REPO_DIR ...]

Pass the public repository and, if you have it, the private repository, so
rules are checked together in the order Wazuh loads them (by file name):

    python3 tools/check-duplicates.py . ../wazuh-private

It reports, and exits non-zero on:
  * a rule ID defined (without overwrite="yes") more than once
  * a rule identical to an earlier rule with the same parent, which can never fire
  * an if_sid / if_matched_sid naming a custom rule that loads later
  * a decoder block defined more than once
  * a CDB list key defined more than once, or two identical list files
  * a custom rule ID (without overwrite="yes") that Wazuh's own ruleset also
    uses: Wazuh loads its own rules first and silently drops the custom rule.
    The stock rules are read from --stock DIR, or from
    /var/ossec/ruleset/rules when it exists (run on a manager or a host with
    the stock ruleset); without either this check is skipped and says so.
Standard library only; nothing is executed from the files it reads.
"""
import collections
import glob
import hashlib
import os
import re
import sys

# Identical list files kept deliberately (each entry a frozenset of paths). None at present.
ALLOWED_IDENTICAL_LISTS = set()

COMMENT = re.compile(r'<!--.*?-->', re.S)
RULE = re.compile(r'<rule\b([^>]*)>(.*?)</rule>', re.S)
PARENTS = re.compile(r'<(if_sid|if_matched_sid)>([^<]*)</\1>')


def strip(text):
    return COMMENT.sub(lambda m: ' ' * len(m.group(0)), text)


STOCK_DEFAULT = '/var/ossec/ruleset/rules'


def stock_ids(stock_dir):
    ids = {}
    for path in sorted(glob.glob(os.path.join(stock_dir, '*.xml'))):
        text = strip(open(path, encoding='utf-8', errors='replace').read())
        for m in RULE.finditer(text):
            rid = re.search(r'\bid="(\d+)"', m.group(1))
            if rid:
                ids.setdefault(int(rid.group(1)), os.path.basename(path))
    return ids


def main(dirs, stock_dir=None):
    problems = []
    files = sorted((os.path.basename(p), p) for d in dirs for p in glob.glob(os.path.join(d, 'rules', '*.xml')))
    rules = []
    for name, path in files:
        text = strip(open(path, encoding='utf-8', errors='replace').read())
        for m in RULE.finditer(text):
            attrs, body = m.group(1), m.group(2)
            rid = re.search(r'\bid="(\d+)"', attrs)
            parents = [int(x) for _, v in PARENTS.findall(body) for x in re.split(r'[,\s]+', v) if x.isdigit()]
            logic = re.sub(r'\s+', ' ', re.sub(r'\bid="\d+"', '', attrs, count=1) + PARENTS.sub('', body)).strip()
            rules.append(dict(file=name, id=int(rid.group(1)) if rid else None,
                              overwrite='overwrite="yes"' in attrs, parents=parents, logic=logic))
    first = {}
    for pos, r in enumerate(rules):
        if r['id'] is None or r['overwrite']:
            continue
        if r['id'] in first:
            problems.append(f"duplicate rule ID {r['id']}: {rules[first[r['id']]]['file']} and {r['file']}")
        else:
            first[r['id']] = pos
    if stock_dir is None and os.path.isdir(STOCK_DEFAULT):
        stock_dir = STOCK_DEFAULT
    if stock_dir:
        stock = stock_ids(stock_dir)
        problems += [f"rule ID {rid} in {rules[pos]['file']} is also Wazuh's own rule in {stock[rid]}; Wazuh keeps its own"
                     for rid, pos in sorted(first.items()) if rid in stock]
    seen = {}
    for pos, r in enumerate(rules):
        for p in r['parents']:
            if p in first and first[p] > pos:
                problems.append(f"rule {r['id']} in {r['file']} chains to {p}, which loads later ({rules[first[p]]['file']})")
        if r['overwrite']:
            continue
        key = (r['logic'], tuple(sorted(r['parents'])))
        if key in seen:
            problems.append(f"rule {r['id']} in {r['file']} is identical to {seen[key]['id']} in {seen[key]['file']} and can never fire")
        else:
            seen[key] = r
    decoders = collections.defaultdict(list)
    for d in dirs:
        for path in sorted(glob.glob(os.path.join(d, 'decoders', '*.xml'))):
            text = strip(open(path, encoding='utf-8', errors='replace').read())
            for m in re.finditer(r'<decoder\b.*?</decoder>', text, re.S):
                decoders[re.sub(r'\s+', ' ', m.group(0))].append(os.path.basename(path))
    for block, where in decoders.items():
        if len(where) > 1:
            problems.append(f"decoder defined {len(where)} times in {', '.join(sorted(set(where)))}: {block[:80]}")
    digests = collections.defaultdict(list)
    for d in dirs:
        for path in sorted(glob.glob(os.path.join(d, 'lists', '**', '*'), recursive=True)):
            if not os.path.isfile(path) or path.endswith('.cdb'):
                continue
            data = open(path, 'rb').read()
            digests[hashlib.sha256(data).hexdigest()].append(os.path.relpath(path, d))
            keys = collections.Counter(line.split(':', 1)[0] for line in data.decode('utf-8', 'replace').splitlines() if line.strip())
            problems += [f"list {os.path.relpath(path, d)}: key {k} defined {n} times" for k, n in keys.items() if n > 1]
    problems += [f"identical lists: {', '.join(p)}" for p in digests.values()
                 if len(p) > 1 and frozenset(p) not in ALLOWED_IDENTICAL_LISTS]
    print(f"checked {len(files)} rule files, {len(rules)} rules, {len(decoders)} distinct decoders"
          + (f", against the stock rules in {stock_dir}" if stock_dir else "; stock rules not checked (no --stock and no /var/ossec/ruleset/rules)"))
    for p in problems:
        print('  ' + p)
    print('no duplicates found' if not problems else f'{len(problems)} problem(s) found')
    return 1 if problems else 0


if __name__ == '__main__':
    args = sys.argv[1:]
    stock = None
    if args[:1] == ['--stock']:
        if len(args) < 2:
            sys.exit('--stock needs a directory')
        stock, args = args[1], args[2:]
        if not os.path.isdir(stock):
            sys.exit(f'--stock: {stock} is not a directory')
    sys.exit(main(args or ['.'], stock))
