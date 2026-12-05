#!/usr/bin/env python3
"""Collect the Slack Enterprise Grid audit log into a JSON-lines file for the Wazuh agent (rules/234100-slack.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run reads https://api.slack.com/audit/v1/logs from the newest entry the last run wrote, follows the cursor, and
appends the new entries, oldest first, one JSON object per line, each with "slack_log": "audit". Run it every minute
or two from a systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>slack</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/slack_audit_logs.py --config /etc/slack-collector/slack.conf</command>
      <interval>2m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/slack/audit.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    token_file=/etc/slack-collector/token        (a user token with only the auditlogs:read scope, mode 0600)
    output=/var/log/slack/audit.json

The Audit Logs API exists only on Slack Enterprise Grid; the token belongs to an app installed on the organisation by
an Owner. The token is never written out, only api.slack.com is contacted, and redirects are refused.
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

NAME = 'slack_audit_logs'
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
MAX_PAGES = 200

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
    for key in ('token_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from the configuration')
    private_file(conf['token_file'])
    with open(conf['token_file'], encoding='utf-8') as f:
        token = f.read().strip()
    if not token.startswith('xox'):
        fail('the token file does not hold a Slack token')
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    state = load_state(state_path)
    now = datetime.datetime.now(datetime.timezone.utc)
    last = when(state['last']) if state.get('last') else now - FIRST_RUN_LOOKBACK
    seen = set(state.get('seen', []))
    params = {'oldest': int(last.timestamp()), 'limit': 200}
    records = []
    for _ in range(MAX_PAGES):
        req = urllib.request.Request('https://api.slack.com/audit/v1/logs?' + urllib.parse.urlencode(params),
                                     headers={'Authorization': f'Bearer {token}', 'Accept': 'application/json',
                                              'User-Agent': 'uk-cyber-defence-wazuh-slack-collector/1.0'})
        body = open_json(req)
        if body.get('ok') is False:
            fail(f"Slack refused the request: {str(body.get('error', ''))[:100]}")
        records += body.get('entries') or []
        cursor = (body.get('response_metadata') or {}).get('next_cursor')
        if not cursor:
            break
        params['cursor'] = cursor
    with open(conf['output'], 'a', encoding='utf-8') as out:
        newest, seen = write_new(out, records, last, seen, lambda r: r.get('date_create'), {'slack_log': 'audit'})
    save_state(state_path, {'last': newest.isoformat(), 'seen': sorted(seen)})


if __name__ == '__main__':
    main()
