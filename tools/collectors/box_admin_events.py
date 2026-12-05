#!/usr/bin/env python3
"""Collect Box enterprise (admin log) events into a JSON-lines file for the Wazuh agent (rules/234300-box.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run obtains a token with Box's client credentials grant for the enterprise, reads
https://api.box.com/2.0/events?stream_type=admin_logs_streaming from the stream position the last run saved, and
appends the events, one JSON object per line, each with "box_log": "admin". Run it every minute or two from a systemd
timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>box</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/box_admin_events.py --config /etc/box-collector/box.conf</command>
      <interval>2m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/box/admin_events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    enterprise_id=123456
    credentials_file=/etc/box-collector/credentials   (client_id=... and client_secret=..., mode 0600)
    output=/var/log/box/admin_events.json

Create a Platform app in the Box Developer Console with Server Authentication (Client Credentials Grant), App Access
Only, and only the "Manage enterprise properties" scope, which is the scope that reads the admin log, then have a Box
admin authorise it. The secrets and token are never written out, only api.box.com is contacted, and redirects are
refused.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NAME = 'box_admin_events'
MAX_PAGES = 100

def fail(message):
    print(f'{NAME}: {message}', file=sys.stderr)
    sys.exit(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fail(f'refusing a redirect to {urllib.parse.urlparse(newurl).hostname}')


OPENER = urllib.request.build_opener(NoRedirect)


def private_file(path):
    """Refuse secrets in files that group or others can read, or that another user owns."""
    st = os.stat(path)
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        fail(f'{path} must not be accessible by group or others (chmod 600)')
    if st.st_uid != os.geteuid():
        fail(f'{path} must be owned by the user running the collector')


def key_values(path):
    private_file(path)
    out = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                out[key.strip()] = value.strip()
    return out


def open_json(req, opener=None):
    for attempt in range(5):
        try:
            with (opener or OPENER).open(req, timeout=60) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                retry = e.headers.get('Retry-After') if e.headers else None
                time.sleep(min(60, int(retry) if retry and retry.isdigit() else 2 ** attempt * 2))
                continue
            fail(f'API returned HTTP {e.code}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)
    fail('API unreachable')


def when(ts):
    """Order timestamps by time, not by text."""
    try:
        if isinstance(ts, (int, float)):
            return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
        value = datetime.datetime.fromisoformat(str(ts).replace('Z', '+00:00'))
        return value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)
    except (AttributeError, ValueError, OSError):
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


def load_state(path):
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    return {}


def save_state(path, state):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(state, f)
    os.replace(tmp, path)


def digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def write_new(out, records, last, seen, stamp, tag):
    """Write records newer than the last run, oldest first; return the new (last, seen) pair."""
    fresh = [r for r in records if when(stamp(r)) > last or (when(stamp(r)) == last and digest(r) not in seen)]
    fresh.sort(key=lambda r: when(stamp(r)))
    for r in fresh:
        out.write(json.dumps(dict(r, **tag), separators=(',', ':')) + '\n')
    out.flush()
    if not fresh:
        return last, seen
    newest = when(stamp(fresh[-1]))
    at_newest = {digest(r) for r in fresh if when(stamp(r)) == newest}
    return newest, (at_newest | seen) if newest == last else at_newest


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--config', required=True)
    conf = key_values(ap.parse_args().config)
    for key in ('enterprise_id', 'credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from the configuration')
    if not conf['enterprise_id'].isdigit():
        fail('enterprise_id must be the numeric Box enterprise ID')
    creds = key_values(conf['credentials_file'])
    if not creds.get('client_id') or not creds.get('client_secret'):
        fail('client_id and client_secret are needed in the credentials file')
    data = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': creds['client_id'],
                                   'client_secret': creds['client_secret'], 'box_subject_type': 'enterprise',
                                   'box_subject_id': conf['enterprise_id']}).encode()
    token = open_json(urllib.request.Request('https://api.box.com/oauth2/token', data=data, method='POST', headers={
        'Content-Type': 'application/x-www-form-urlencoded'})).get('access_token')
    if not token:
        fail('no access token returned')
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    state = load_state(state_path)
    position = state.get('stream_position', 'now')
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for _ in range(MAX_PAGES):
            query = urllib.parse.urlencode({'stream_type': 'admin_logs_streaming', 'stream_position': position,
                                            'limit': 500})
            body = open_json(urllib.request.Request(f'https://api.box.com/2.0/events?{query}', headers={
                'Authorization': f'Bearer {token}', 'Accept': 'application/json',
                'User-Agent': 'uk-cyber-defence-wazuh-box-collector/1.0'}))
            entries = body.get('entries') or []
            for event in entries:
                out.write(json.dumps(dict(event, box_log='admin'), separators=(',', ':')) + '\n')
            out.flush()
            position = str(body.get('next_stream_position') or position)
            if not entries:
                break
    save_state(state_path, {'stream_position': position})


if __name__ == '__main__':
    main()
