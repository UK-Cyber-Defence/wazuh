#!/usr/bin/env python3
"""Collect Salesforce login history and the setup audit trail into a JSON-lines file for the Wazuh agent
(rules/234200-salesforce.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run obtains a token with the OAuth client credentials flow from the org's My Domain, runs two SOQL queries for
the records created since the last run (LoginHistory, with each user's username added, and SetupAuditTrail), and
appends them oldest first, one JSON object per line, each with "salesforce_log" set to "login" or "setup_audit"
and with copies of Status and Action as sf_status and sf_action, which Wazuh rules can name.
Run it every five minutes from a systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>salesforce</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/salesforce_audit.py --config /etc/salesforce-collector/salesforce.conf</command>
      <interval>5m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/salesforce/audit.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    my_domain=https://example.my.salesforce.com
    credentials_file=/etc/salesforce-collector/credentials   (client_id=... and client_secret=..., mode 0600)
    output=/var/log/salesforce/audit.json

Create a connected app with "Enable Client Credentials Flow", set its run-as user to an integration user whose
profile or permission set grants only API Enabled and View Setup and Configuration (needed to read SetupAuditTrail
and LoginHistory), and give the app the "api" scope. The secrets and token are never written out, only the
configured My Domain host on salesforce.com is contacted, and redirects are refused.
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

NAME = 'salesforce_audit'
API = 'v60.0'
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
MAX_PAGES = 100
QUERIES = (
    ('login', 'LoginTime', 'SELECT Id, LoginTime, UserId, LoginType, LoginUrl, SourceIp, Status, Application, '
                           'Browser, Platform, AuthenticationServiceId, CountryIso FROM LoginHistory '
                           'WHERE LoginTime >= {since} ORDER BY LoginTime'),
    ('setup_audit', 'CreatedDate', 'SELECT Id, Action, Section, Display, CreatedDate, CreatedBy.Username, '
                                   'DelegateUser, ResponsibleNamespacePrefix FROM SetupAuditTrail '
                                   'WHERE CreatedDate >= {since} ORDER BY CreatedDate'),
)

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


def soql(host, token, query):
    rows, url = [], f'https://{host}/services/data/{API}/query?' + urllib.parse.urlencode({'q': query})
    for _ in range(MAX_PAGES):
        body = open_json(urllib.request.Request(url, headers={'Authorization': f'Bearer {token}',
                                                              'Accept': 'application/json'}))
        rows += body.get('records') or []
        nxt = body.get('nextRecordsUrl')
        if not nxt or not nxt.startswith('/services/data/'):
            break
        url = f'https://{host}{nxt}'
    for row in rows:
        row.pop('attributes', None)
        if isinstance(row.get('CreatedBy'), dict):
            row['CreatedByUsername'] = row.pop('CreatedBy').get('Username')
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--config', required=True)
    conf = key_values(ap.parse_args().config)
    for key in ('my_domain', 'credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from the configuration')
    host = urllib.parse.urlparse(conf['my_domain']).hostname or ''
    if not conf['my_domain'].startswith('https://') or not re.fullmatch(
            r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:my\.salesforce\.com|my\.salesforce\.mil|sandbox\.my\.salesforce\.com)', host):
        fail('my_domain must be the https My Domain URL on my.salesforce.com')
    creds = key_values(conf['credentials_file'])
    if not creds.get('client_id') or not creds.get('client_secret'):
        fail('client_id and client_secret are needed in the credentials file')
    data = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': creds['client_id'],
                                   'client_secret': creds['client_secret']}).encode()
    token = open_json(urllib.request.Request(f'https://{host}/services/oauth2/token', data=data, method='POST',
                                             headers={'Content-Type': 'application/x-www-form-urlencoded'})).get('access_token')
    if not token:
        fail('no access token returned')
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    state = load_state(state_path)
    now = datetime.datetime.now(datetime.timezone.utc)
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for name, stamp_key, query in QUERIES:
            mine = state.get(name, {})
            last = when(mine['last']) if mine.get('last') else now - FIRST_RUN_LOOKBACK
            rows = soql(host, token, query.format(since=last.strftime('%Y-%m-%dT%H:%M:%SZ')))
            if name == 'login':
                ids = sorted({r['UserId'] for r in rows if re.fullmatch(r'[A-Za-z0-9]{15,18}', str(r.get('UserId')))})
                names = {}
                for i in range(0, len(ids), 200):
                    chunk = ','.join(f"'{x}'" for x in ids[i:i + 200])
                    for u in soql(host, token, f'SELECT Id, Username FROM User WHERE Id IN ({chunk})'):
                        names[u['Id']] = u.get('Username')
                for r in rows:
                    r['Username'] = names.get(r.get('UserId'), '')
            for r in rows:
                # Wazuh reserves "status" and "action" (in any capitalisation) for its own fields, so rules cannot
                # name Salesforce's Status and Action keys; add copies they can use.
                if 'Status' in r:
                    r['sf_status'] = r['Status']
                if 'Action' in r:
                    r['sf_action'] = r['Action']
            newest, seen = write_new(out, rows, last, set(mine.get('seen', [])),
                                     lambda r, k=stamp_key: str(r.get(k, '')).replace('+0000', '+00:00'),
                                     {'salesforce_log': name})
            state[name] = {'last': newest.isoformat(), 'seen': sorted(seen)}
    save_state(state_path, state)


if __name__ == '__main__':
    main()
