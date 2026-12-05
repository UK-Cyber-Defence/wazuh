#!/usr/bin/env python3
"""Collect OneLogin events into a JSON-lines file for the Wazuh agent (rules/232800-onelogin.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run obtains an OAuth access token with the client credentials grant, fetches the events created since the last
run from https://<subdomain>.onelogin.com/api/1/events, follows the pagination links, appends one JSON object per
line to the output file and records where it stopped. Run it every minute or two from a systemd timer, or from the
agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>onelogin</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/onelogin_events.py --config /etc/onelogin-collector/onelogin.conf</command>
      <interval>1m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/onelogin/events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    base_url=https://example.onelogin.com
    credentials_file=/etc/onelogin-collector/credentials   (two lines, client_id=... and client_secret=..., mode 0600)
    output=/var/log/onelogin/events.json

Create the API credential in OneLogin with the "Read all" scope, which is the least that can read events. The
credentials and access token are never written to the output or the state file. Only HTTPS URLs on onelogin.com are
accepted, and redirects are refused, so the credentials cannot be sent elsewhere.
"""
import argparse
import base64
import datetime
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_SUFFIX = '.onelogin.com'
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
MAX_PAGES = 200


def fail(message):
    print(f'onelogin_events: {message}', file=sys.stderr)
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
    for key in ('base_url', 'credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from {path}')
    url = urllib.parse.urlparse(conf['base_url'])
    if url.scheme != 'https' or not url.hostname or not url.hostname.endswith(ALLOWED_SUFFIX):
        fail('base_url must be an https URL on onelogin.com')
    conf['host'] = url.hostname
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
            fail(f'OneLogin API returned HTTP {e.code}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)
    fail('OneLogin API unreachable')


def token(conf):
    req = urllib.request.Request(f"https://{conf['host']}/auth/oauth2/v2/token",
                                 data=json.dumps({'grant_type': 'client_credentials'}).encode(),
                                 headers={'Authorization': f"Basic {conf['basic']}",
                                          'Content-Type': 'application/json'}, method='POST')
    value = open_json(req).get('access_token')
    if not value:
        fail('no access token returned')
    return value


def get(url, conf, access):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != 'https' or parsed.hostname != conf['host']:
        fail('refusing to follow a link to another host')
    return open_json(urllib.request.Request(url, headers={
        'Authorization': f'Bearer {access}', 'Accept': 'application/json',
        'User-Agent': 'uk-cyber-defence-wazuh-onelogin-collector/1.0'}))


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
    since = state.get('since') or (datetime.datetime.now(datetime.timezone.utc)
                                   - FIRST_RUN_LOOKBACK).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    last_id = int(state.get('last_id', 0))
    access = token(conf)
    url = f"https://{conf['host']}/api/1/events?" + urllib.parse.urlencode({'since': since, 'sort': '+id'})
    newest, top = since, last_id
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for _ in range(MAX_PAGES):
            body = get(url, conf, access)
            for event in body.get('data') or []:
                event_id = int(event.get('id') or 0)
                if event_id <= last_id:
                    continue  # "since" is inclusive: skip what the last run already wrote
                out.write(json.dumps(event, separators=(',', ':')) + '\n')
                top = max(top, event_id)
                newest = event.get('created_at') or newest  # ascending by id, so the last is the newest
            out.flush()
            url = (body.get('pagination') or {}).get('next_link')
            if not url:
                break
    tmp = state_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'since': newest, 'last_id': top}, f)
    os.replace(tmp, state_path)


if __name__ == '__main__':
    main()
