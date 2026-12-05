#!/usr/bin/env python3
"""Collect JumpCloud Directory Insights events into a JSON-lines file for the Wazuh agent (rules/232900-jumpcloud.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run fetches the events recorded since the last run from the Directory Insights API
(POST https://api.jumpcloud.com/insights/directory/v1/events, or api.eu.jumpcloud.com for the EU region), pages
through them with the search_after cursor, appends one JSON object per line to the output file and records where it
stopped. Run it every minute or two from a systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>jumpcloud</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/jumpcloud_events.py --config /etc/jumpcloud-collector/jumpcloud.conf</command>
      <interval>1m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/jumpcloud/events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    region=us                                    (us or eu)
    key_file=/etc/jumpcloud-collector/api_key    (the API key of a JumpCloud administrator with the Read Only role,
                                                  file mode 0600)
    output=/var/log/jumpcloud/events.json
    org_id=...                                   (optional; only for multi-tenant portal administrators)

The key is never written to the output or the state file. Only JumpCloud's own API hosts are used, and redirects are
refused, so the key cannot be sent elsewhere.
"""
import argparse
import datetime
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HOSTS = {'us': 'api.jumpcloud.com', 'eu': 'api.eu.jumpcloud.com'}
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
PAGE_SIZE = 1000
MAX_PAGES = 100


def fail(message):
    print(f'jumpcloud_events: {message}', file=sys.stderr)
    sys.exit(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fail(f'refusing a redirect to {urllib.parse.urlparse(newurl).hostname}')


OPENER = urllib.request.build_opener(NoRedirect)


def private_file(path):
    st = os.stat(path)
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        fail(f'{path} must not be accessible by group or others (chmod 600)')
    if st.st_uid != os.geteuid():
        fail(f'{path} must be owned by the user running the collector')


def read_config(path):
    private_file(path)
    conf = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                conf[key.strip()] = value.strip()
    for key in ('key_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from {path}')
    conf['host'] = HOSTS.get(conf.get('region', 'us'))
    if not conf['host']:
        fail('region must be us or eu')
    if conf.get('org_id') and not re.fullmatch(r'[0-9a-f]{24}', conf['org_id']):
        fail('org_id must be a 24-character JumpCloud organisation ID')
    private_file(conf['key_file'])
    with open(conf['key_file'], encoding='utf-8') as f:
        conf['key'] = f.read().strip()
    if not conf['key']:
        fail('the key file is empty')
    return conf


def query(conf, body):
    headers = {'x-api-key': conf['key'], 'Content-Type': 'application/json', 'Accept': 'application/json',
               'User-Agent': 'uk-cyber-defence-wazuh-jumpcloud-collector/1.0'}
    if conf.get('org_id'):
        headers['x-org-id'] = conf['org_id']
    req = urllib.request.Request(f"https://{conf['host']}/insights/directory/v1/events",
                                 data=json.dumps(body).encode(), headers=headers, method='POST')
    for attempt in range(5):
        try:
            with OPENER.open(req, timeout=60) as resp:
                events = json.loads(resp.read().decode('utf-8'))
                cursor = resp.headers.get('X-Search_after')
                return events if isinstance(events, list) else [], json.loads(cursor) if cursor else None
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                time.sleep(min(60, 2 ** attempt * 2))
                continue
            fail(f'JumpCloud API returned HTTP {e.code}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)
    fail('JumpCloud API unreachable')


def when(ts):
    """Order timestamps by time, not by text: JumpCloud's fractions of a second vary in length."""
    try:
        return datetime.datetime.fromisoformat(ts.replace('Z', '+00:00'))
    except (AttributeError, ValueError):
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--config', required=True)
    args = ap.parse_args()
    conf = read_config(args.config)
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    state = {}
    if os.path.exists(state_path):
        with open(state_path, encoding='utf-8') as f:
            state = json.load(f)
    start = state.get('start') or (datetime.datetime.now(datetime.timezone.utc)
                                   - FIRST_RUN_LOOKBACK).strftime('%Y-%m-%dT%H:%M:%SZ')
    seen = set(state.get('ids_at_start', []))
    newest, ids_at_newest = start, set(seen)
    body = {'service': ['all'], 'start_time': start, 'limit': PAGE_SIZE, 'sort': 'ASC'}
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for _ in range(MAX_PAGES):
            events, cursor = query(conf, body)
            for event in events:
                event_id, ts = event.get('id'), event.get('timestamp') or ''
                if event_id in seen:
                    continue  # start_time is inclusive: skip what the last run already wrote at that instant
                out.write(json.dumps(event, separators=(',', ':')) + '\n')
                if when(ts) > when(newest):
                    newest, ids_at_newest = ts, {event_id}
                elif when(ts) == when(newest):
                    ids_at_newest.add(event_id)
            out.flush()
            if len(events) < PAGE_SIZE or not cursor:
                break
            body['search_after'] = cursor
    tmp = state_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'start': newest, 'ids_at_start': sorted(i for i in ids_at_newest if i)}, f)
    os.replace(tmp, state_path)


if __name__ == '__main__':
    main()
