#!/usr/bin/env python3
"""Collect LastPass Business event reports into a JSON-lines file for the Wazuh agent (rules/234500-lastpass.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run calls the Enterprise API (POST https://lastpass.com/enterpriseapi.php, command "reporting") for the events
since the last run and appends the new ones, oldest first, one JSON object per line, each with "lastpass_log":
"event". LastPass reports times in US Eastern time; the collector adds "TimeUTC", and a copy of Action as
"lp_action", because Wazuh reserves the name action for its own field. Run it every five minutes from a
systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>lastpass</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/lastpass_events.py --config /etc/lastpass-collector/lastpass.conf</command>
      <interval>5m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/lastpass/events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    region=us                                        (us, or eu for lastpass.eu)
    credentials_file=/etc/lastpass-collector/credentials   (cid=... and provhash=..., mode 0600)
    output=/var/log/lastpass/events.json

The account number (cid) and provisioning hash (provhash) come from the Admin Console, Advanced, Enterprise API.
The provisioning hash grants full Enterprise API access, so keep it in its own locked-down file and regenerate it if
the host is rebuilt. The secrets are never written out, only lastpass.com (or lastpass.eu) is contacted, and
redirects are refused.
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
import zoneinfo

NAME = 'lastpass_events'
HOSTS = {'us': 'https://lastpass.com/enterpriseapi.php', 'eu': 'https://lastpass.eu/enterpriseapi.php'}
EASTERN = zoneinfo.ZoneInfo('America/New_York')
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)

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


def to_utc(eastern):
    try:
        return datetime.datetime.strptime(eastern, '%Y-%m-%d %H:%M:%S').replace(tzinfo=EASTERN).astimezone(
            datetime.timezone.utc)
    except (TypeError, ValueError):
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--config', required=True)
    conf = key_values(ap.parse_args().config)
    for key in ('credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from the configuration')
    url = HOSTS.get(conf.get('region', 'us'))
    if not url:
        fail('region must be us or eu')
    creds = key_values(conf['credentials_file'])
    if not creds.get('cid', '').isdigit() or not creds.get('provhash'):
        fail('cid (numeric) and provhash are needed in the credentials file')
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    state = load_state(state_path)
    now = datetime.datetime.now(datetime.timezone.utc)
    last = when(state['last']) if state.get('last') else now - FIRST_RUN_LOOKBACK
    body = {'cid': int(creds['cid']), 'provhash': creds['provhash'], 'cmd': 'reporting',
            'data': {'from': last.astimezone(EASTERN).strftime('%Y-%m-%d %H:%M:%S'),
                     'to': now.astimezone(EASTERN).strftime('%Y-%m-%d %H:%M:%S'), 'search': '', 'user': 'allusers',
                     'format': 'siem'}}
    reply = open_json(urllib.request.Request(url, data=json.dumps(body).encode(), method='POST', headers={
        'Content-Type': 'application/json', 'User-Agent': 'uk-cyber-defence-wazuh-lastpass-collector/1.0'}))
    if reply.get('status') not in (None, 'OK'):
        fail(f"LastPass refused the request: {str(reply.get('error', reply.get('status')))[:100]}")
    data = reply.get('data') or {}
    records = list(data.values()) if isinstance(data, dict) else list(data)
    for r in records:
        r['TimeUTC'] = to_utc(r.get('Time')).strftime('%Y-%m-%dT%H:%M:%SZ')
        r['lp_action'] = r.get('Action', '')  # Wazuh rules cannot name a key called Action (reserved field name)
    with open(conf['output'], 'a', encoding='utf-8') as out:
        newest, seen = write_new(out, records, last, set(state.get('seen', [])), lambda r: r.get('TimeUTC'),
                                 {'lastpass_log': 'event'})
    save_state(state_path, {'last': newest.isoformat(), 'seen': sorted(seen)})


if __name__ == '__main__':
    main()
