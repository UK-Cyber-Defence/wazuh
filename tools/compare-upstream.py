#!/usr/bin/env python3
"""
UK Cyber Defence - compare an upstream Wazuh ruleset (for example socfortress/Wazuh-Rules) with this one.

Usage:  python3 -I tools/compare-upstream.py UPSTREAM_DIR OUT_JSON . ../wazuh-private

Rules are matched by content, not by file name or ID, because many files here were renumbered when they were
brought in. Each upstream rule is reported as:
  identical                 same ID, same logic, same parents and level
  same_id_variant           same ID and logic, different parents or level
  renumbered                same logic under another ID here
  desc_match_logic_differs  same description, different logic
  id_collision_missing      not here, and its upstream ID is used here by a different rule
  missing                   not here
Decoders are matched by name and body. Standard library only; nothing is executed from the files it reads.
See SOCFORTRESS_SYNC.md.
"""
import glob, json, os, re, sys, collections

COMMENT = re.compile(r'<!--.*?-->', re.S)
RULE = re.compile(r'<rule\b([^>]*)>(.*?)</rule>', re.S)
GROUP = re.compile(r'<group\s+name="([^"]*)"\s*>(.*?)</group>', re.S)
DESC = re.compile(r'<description>(.*?)</description>', re.S)
PARENTS = re.compile(r'<(if_sid|if_matched_sid|if_group|if_matched_group)>([^<]*)</\1>')
NOISE = re.compile(r'<(description|mitre|group|options|info)\b.*?</\1>|<options>[^<]*</options>', re.S)
DECODER = re.compile(r'<decoder\s+name="([^"]+)"[^>]*>(.*?)</decoder>', re.S)


def ws(s):
    return re.sub(r'\s+', ' ', s).strip()


def parse_rules(path, src):
    text = COMMENT.sub('', open(path, encoding='utf-8', errors='replace').read())
    out = []
    # map each rule to its enclosing group name
    spans = [(m.start(), m.end(), m.group(1)) for m in GROUP.finditer(text)]
    for m in RULE.finditer(text):
        attrs, body = m.group(1), m.group(2)
        rid = re.search(r'\bid="(\d+)"', attrs)
        lvl = re.search(r'\blevel="(\d+)"', attrs)
        d = DESC.search(body)
        grp = next((g for a, b, g in spans if a <= m.start() < b), '')
        parents = PARENTS.findall(body)
        matcher = ws(NOISE.sub('', PARENTS.sub('', body)))
        attr_rest = ws(re.sub(r'\b(id|level)="[^"]*"', '', attrs))
        out.append(dict(src=src, file=os.path.relpath(path, src), id=int(rid.group(1)) if rid else None,
                        level=int(lvl.group(1)) if lvl else None,
                        desc=ws(d.group(1)) if d else '', parents=[(t, ws(v)) for t, v in parents],
                        matcher=matcher, attrs=attr_rest, group=grp,
                        raw=m.group(0)))
    return out


def parse_decoders(path, src):
    text = COMMENT.sub('', open(path, encoding='utf-8', errors='replace').read())
    return [dict(src=src, file=os.path.relpath(path, src), name=m.group(1), body=ws(m.group(2)))
            for m in DECODER.finditer(text)]


def norm_desc(s):
    s = re.sub(r'\$\([^)]*\)', '$', s.lower())
    return re.sub(r'[^a-z0-9$]+', ' ', s).strip()


def main():
    up, out, ours = sys.argv[1], sys.argv[2], sys.argv[3:]
    up_rules, up_dec, our_rules, our_dec = [], [], [], []
    for p in sorted(glob.glob(os.path.join(up, '**', '*.xml'), recursive=True)):
        txt = open(p, encoding='utf-8', errors='replace').read()
        if '<rule ' in txt:
            up_rules += parse_rules(p, up)
        if '<decoder ' in txt:
            up_dec += parse_decoders(p, up)
    for d in ours:
        for p in sorted(glob.glob(os.path.join(d, 'rules', '*.xml'))):
            our_rules += parse_rules(p, d)
        for p in sorted(glob.glob(os.path.join(d, 'decoders', '*.xml'))):
            our_dec += parse_decoders(p, d)
    by_id = collections.defaultdict(list)
    by_sig = collections.defaultdict(list)
    by_desc = collections.defaultdict(list)
    for r in our_rules:
        by_id[r['id']].append(r)
        by_sig[(r['matcher'], r['attrs'])].append(r)
        by_desc[norm_desc(r['desc'])].append(r)
    res = []
    for r in up_rules:
        same_id = by_id.get(r['id'], [])
        status, match = None, None
        for o in same_id:
            if o['matcher'] == r['matcher'] and norm_desc(o['desc']) == norm_desc(r['desc']):
                status, match = ('identical' if o['parents'] == r['parents'] and o['level'] == r['level']
                                 else 'same_id_variant'), o
                break
        if not status:
            sig = by_sig.get((r['matcher'], r['attrs']), [])
            cand = [o for o in sig if norm_desc(o['desc']) == norm_desc(r['desc'])] or sig
            if cand and r['matcher']:
                status, match = 'renumbered', cand[0]
        if not status:
            cand = by_desc.get(norm_desc(r['desc']), [])
            if cand and r['desc']:
                status, match = 'desc_match_logic_differs', cand[0]
        if not status and same_id:
            status, match = 'id_collision_missing', same_id[0]
        if not status:
            status = 'missing'
        res.append(dict(up_file=r['file'], id=r['id'], level=r['level'], desc=r['desc'], status=status,
                        parents=r['parents'], group=r['group'],
                        ours=(f"{match['file']}#{match['id']}" if match else None)))
    our_dec_names = collections.defaultdict(list)
    for d in our_dec:
        our_dec_names[d['name']].append(d)
    dres = []
    for d in up_dec:
        o = our_dec_names.get(d['name'], [])
        st = 'missing' if not o else ('identical' if any(x['body'] == d['body'] for x in o) else 'differs')
        dres.append(dict(up_file=d['file'], name=d['name'], status=st,
                         ours=[x['file'] for x in o]))
    json.dump(dict(rules=res, decoders=dres), open(out, 'w'), indent=1)
    c = collections.Counter(x['status'] for x in res)
    print('upstream rules', len(up_rules), dict(c))
    print('upstream decoders', len(up_dec), dict(collections.Counter(x['status'] for x in dres)))
    per = collections.defaultdict(collections.Counter)
    for x in res:
        per[x['up_file']][x['status']] += 1
    for f, cc in sorted(per.items()):
        if set(cc) - {'identical', 'renumbered'}:
            print(f'{f}: {dict(cc)}')


if __name__ == '__main__':
    main()
