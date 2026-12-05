#!/usr/bin/env python3
"""Collect the Dropbox team activity log into a JSON-lines file for the Wazuh agent (rules/233900-dropbox.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run exchanges a long-lived refresh token for an access token, then reads https://api.dropboxapi.com/2/team_log/
get_events (the first time) or get_events/continue with the cursor saved by the last run, and appends one JSON
object per line. Dropbox nests its event type under ".tag" keys, so each record gains flat copies of the fields the
rules use: dbx_event, dbx_category, dbx_actor, dbx_ip and dbx_description. Run it every minute or two from a systemd
timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>dropbox</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/dropbox_team_events.py --config /etc/dropbox-collector/dropbox.conf</command>
      <interval>2m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/dropbox/team_events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    credentials_file=/etc/dropbox-collector/credentials   (app_key=..., app_secret=... and refresh_token=..., mode 0600)
    output=/var/log/dropbox/team_events.json

Create a scoped app in the Dropbox App Console with "Team" access and only the events.read scope, and authorise it
once as a team administrator to obtain the refresh token. The secrets and tokens are never written out, only
api.dropboxapi.com is contacted, and redirects are refused.
"""
import argparse
import datetime
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = 'https://api.dropboxapi.com'
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
MAX_CALLS = 200


def fail(message):
    print(f'dropbox_team_events: {message}', file=sys.stderr)
    sys.exit(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fail(f'refusing a redirect to {urllib.parse.urlparse(newurl).hostname}')


OPENER = urllib.request.build_opener(NoRedirect)


class CursorReset(Exception):
    pass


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
    for key in ('credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from {path}')
    creds = key_values(conf['credentials_file'])
    for key in ('app_key', 'app_secret', 'refresh_token'):
        if not creds.get(key):
            fail(f'{key} is needed in the credentials file')
    conf['creds'] = creds
    return conf


def post(path, body, access=None, form=False):
    if form:
        data, ctype = urllib.parse.urlencode(body).encode(), 'application/x-www-form-urlencoded'
    else:
        data, ctype = json.dumps(body).encode(), 'application/json'
    headers = {'Content-Type': ctype, 'User-Agent': 'uk-cyber-defence-wazuh-dropbox-collector/1.0'}
    if access:
        headers['Authorization'] = f'Bearer {access}'
    req = urllib.request.Request(API + path, data=data, headers=headers, method='POST')
    for attempt in range(5):
        try:
            with OPENER.open(req, timeout=60) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            if e.code == 409 and path.endswith('/continue'):
                raise CursorReset()
            if e.code == 429 or e.code >= 500:
                time.sleep(min(60, 2 ** attempt * 2))
                continue
            fail(f'Dropbox API returned HTTP {e.code} for {path}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)
    fail('Dropbox API unreachable')


def tag(value):
    return value.get('.tag', '') if isinstance(value, dict) else ''


def flatten(event):
    actor = event.get('actor') or {}
    who = actor.get('user') or actor.get('admin') or actor.get('app') or {}
    if isinstance(who, dict) and not who.get('email') and isinstance(who.get('display_name'), str):
        email = who.get('display_name')
    else:
        email = who.get('email', '') if isinstance(who, dict) else ''
    origin = event.get('origin') or {}
    geo = origin.get('geo_location') or {}
    etype = event.get('event_type') or {}
    return dict(event, dbx_event=tag(etype), dbx_category=tag(event.get('event_category')), dbx_actor=email,
                dbx_ip=geo.get('ip_address', ''), dbx_description=etype.get('description', ''))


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
    creds = conf['creds']
    access = post('/oauth2/token', {'grant_type': 'refresh_token', 'refresh_token': creds['refresh_token'],
                                    'client_id': creds['app_key'], 'client_secret': creds['app_secret']},
                  form=True).get('access_token')
    if not access:
        fail('no access token returned')

    def start(since):
        return post('/2/team_log/get_events', {'limit': 1000, 'time': {'start_time': since}}, access)

    cursor, last = state.get('cursor'), state.get('last')
    with open(conf['output'], 'a', encoding='utf-8') as out:
        if cursor:
            try:
                body = post('/2/team_log/get_events/continue', {'cursor': cursor}, access)
            except CursorReset:
                # The cursor expired; start again from the newest event written, which may repeat that one event.
                body = start(last or (datetime.datetime.now(datetime.timezone.utc)
                                      - FIRST_RUN_LOOKBACK).strftime('%Y-%m-%dT%H:%M:%SZ'))
        else:
            body = start((datetime.datetime.now(datetime.timezone.utc)
                          - FIRST_RUN_LOOKBACK).strftime('%Y-%m-%dT%H:%M:%SZ'))
        for _ in range(MAX_CALLS):
            for event in body.get('events') or []:
                out.write(json.dumps(flatten(event), separators=(',', ':')) + '\n')
                last = event.get('timestamp') or last
            out.flush()
            cursor = body.get('cursor') or cursor
            if not body.get('has_more'):
                break
            body = post('/2/team_log/get_events/continue', {'cursor': cursor}, access)
    tmp = state_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'cursor': cursor, 'last': last}, f)
    os.replace(tmp, state_path)


if __name__ == '__main__':
    main()
