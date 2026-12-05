#!/usr/bin/env python3
"""Collect Zoom sign-in activity and admin operation logs into a JSON-lines file for the Wazuh agent
(rules/233800-zoom.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run obtains an access token for a Server-to-Server OAuth app, reads GET https://api.zoom.us/v2/report/activities
and /v2/report/operationlogs for the days since the last run, and appends the records it has not written before, one
JSON object per line, each with "zoom_log" set to "activity" or "operation". Run it every five minutes from a
systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>zoom</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/zoom_reports.py --config /etc/zoom-collector/zoom.conf</command>
      <interval>5m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/zoom/reports.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    account_id=...
    credentials_file=/etc/zoom-collector/credentials   (two lines, client_id=... and client_secret=..., mode 0600)
    output=/var/log/zoom/reports.json

Create a Server-to-Server OAuth app in the Zoom App Marketplace with only the scopes
report:read:sign_in_sign_out_activities:admin and report:read:operation_logs:admin (report:read:admin on accounts
without granular scopes). Zoom reports have no record IDs, so the collector remembers a hash of each record at the
newest timestamp it has written. The credentials and token are never written out, only zoom.us and api.zoom.us are
contacted, and redirects are refused.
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

FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
LOGS = (('activity', 'activities', 'activity_logs'), ('operation', 'operationlogs', 'operation_logs'))
MAX_PAGES = 100


def fail(message):
    print(f'zoom_reports: {message}', file=sys.stderr)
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


def read_config(path):
    conf = key_values(path)
    for key in ('account_id', 'credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from {path}')
    if not re.fullmatch(r'[A-Za-z0-9_-]{6,64}', conf['account_id']):
        fail('account_id does not look like a Zoom account ID')
    creds = key_values(conf['credentials_file'])
    if not creds.get('client_id') or not creds.get('client_secret'):
        fail('client_id and client_secret are needed in the credentials file')
    conf['basic'] = base64.b64encode(f"{creds['client_id']}:{creds['client_secret']}".encode()).decode()
    return conf


def open_json(req):
    for attempt in range(5):
        try:
            with OPENER.open(req, timeout=60) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                time.sleep(min(60, 2 ** attempt * 2))
                continue
            fail(f'Zoom API returned HTTP {e.code}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)
    fail('Zoom API unreachable')


def token(conf):
    query = urllib.parse.urlencode({'grant_type': 'account_credentials', 'account_id': conf['account_id']})
    req = urllib.request.Request(f'https://zoom.us/oauth/token?{query}', data=b'', method='POST',
                                 headers={'Authorization': f"Basic {conf['basic']}"})
    value = open_json(req).get('access_token')
    if not value:
        fail('no access token returned')
    return value


def report(access, path, params):
    req = urllib.request.Request(f'https://api.zoom.us/v2/report/{path}?{urllib.parse.urlencode(params)}', headers={
        'Authorization': f'Bearer {access}', 'Accept': 'application/json',
        'User-Agent': 'uk-cyber-defence-wazuh-zoom-collector/1.0'})
    return open_json(req)


def when(ts):
    try:
        return datetime.datetime.fromisoformat(ts.replace('Z', '+00:00'))
    except (AttributeError, ValueError):
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


def digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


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
    now = datetime.datetime.now(datetime.timezone.utc)
    access = token(conf)
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for name, path, key in LOGS:
            mine = state.get(name, {})
            last = when(mine['last']) if mine.get('last') else now - FIRST_RUN_LOOKBACK
            seen = set(mine.get('seen', []))
            params = {'from': last.strftime('%Y-%m-%d'), 'to': now.strftime('%Y-%m-%d'), 'page_size': 300}
            fresh = []
            for _ in range(MAX_PAGES):
                body = report(access, path, params)
                for record in body.get(key) or []:
                    t = when(record.get('time'))
                    if t > last or (t == last and digest(record) not in seen):
                        fresh.append(record)
                if not body.get('next_page_token'):
                    break
                params['next_page_token'] = body['next_page_token']
            fresh.sort(key=lambda r: when(r.get('time')))
            for record in fresh:
                out.write(json.dumps(dict(record, zoom_log=name), separators=(',', ':')) + '\n')
            if fresh:
                newest = when(fresh[-1].get('time'))
                at_newest = {digest(r) for r in fresh if when(r.get('time')) == newest}
                if newest == last:
                    at_newest |= seen
                state[name] = {'last': fresh[-1].get('time'), 'seen': sorted(at_newest)}
            out.flush()
    tmp = state_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(state, f)
    os.replace(tmp, state_path)


if __name__ == '__main__':
    main()
