#!/usr/bin/env python3
"""Collect the Okta System Log into a JSON-lines file for the Wazuh agent (rules/231600-okta.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run fetches the events published since the last run from https://<org>.okta.com/api/v1/logs, follows the
pagination links, appends one JSON object per line to the output file and records where it stopped. Run it every
minute or two from a systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>okta</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/okta_system_log.py --config /etc/okta-collector/okta.conf</command>
      <interval>1m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/okta/system.json</location>
    </localfile>

The configuration file holds three lines, key=value, and must not be readable by group or others:
    org_url=https://example.okta.com
    token_file=/etc/okta-collector/token        (an Okta API token for a read-only administrator, file mode 0600)
    output=/var/log/okta/system.json

The token is never written to the output or the state file. Only HTTPS URLs on okta.com, oktapreview.com or
okta-emea.com are accepted, so the token cannot be sent elsewhere by a mistyped or altered configuration. Redirects are refused for the same reason.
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

ALLOWED_SUFFIXES = ('.okta.com', '.oktapreview.com', '.okta-emea.com')
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
MAX_PAGES = 200


def fail(message):
    print(f'okta_system_log: {message}', file=sys.stderr)
    sys.exit(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would carry the Authorization header across a redirect to another host; refuse redirects instead."""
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


def read_config(path):
    private_file(path)
    conf = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                conf[key.strip()] = value.strip()
    for key in ('org_url', 'token_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from {path}')
    url = urllib.parse.urlparse(conf['org_url'])
    if url.scheme != 'https' or not url.hostname or not url.hostname.endswith(ALLOWED_SUFFIXES):
        fail('org_url must be an https URL on an Okta domain')
    conf['host'] = url.hostname
    private_file(conf['token_file'])
    with open(conf['token_file'], encoding='utf-8') as f:
        conf['token'] = f.read().strip()
    if not conf['token']:
        fail('the token file is empty')
    return conf


def request(url, conf):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != 'https' or parsed.hostname != conf['host']:
        fail('refusing to follow a link to another host')
    req = urllib.request.Request(url, headers={'Authorization': f"SSWS {conf['token']}",
                                               'Accept': 'application/json',
                                               'User-Agent': 'uk-cyber-defence-wazuh-okta-collector/1.0'})
    for attempt in range(5):
        try:
            with OPENER.open(req, timeout=60) as resp:
                body = json.loads(resp.read().decode('utf-8'))
                return body, resp.headers.get_all('Link') or []
        except urllib.error.HTTPError as e:
            if e.code == 429:
                reset = int(e.headers.get('X-Rate-Limit-Reset', '0') or 0)
                time.sleep(max(1, min(60, reset - int(time.time()))))
                continue
            if e.code >= 500:
                time.sleep(2 ** attempt)
                continue
            fail(f'Okta API returned HTTP {e.code}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)

    fail('Okta API unreachable')


def next_link(links):
    for header in links:
        for part in header.split(','):
            if 'rel="next"' in part:
                return part[part.find('<') + 1:part.find('>')]
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--config', required=True)
    args = ap.parse_args()
    conf = read_config(args.config)
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    since = None
    if os.path.exists(state_path):
        with open(state_path, encoding='utf-8') as f:
            since = json.load(f).get('since')
    if not since:
        since = (datetime.datetime.now(datetime.timezone.utc) - FIRST_RUN_LOOKBACK).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    url = f"https://{conf['host']}/api/v1/logs?" + urllib.parse.urlencode({'since': since, 'sortOrder': 'ASCENDING',
                                                                             'limit': 1000})
    newest = since
    seen = 0
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for _ in range(MAX_PAGES):
            events, links = request(url, conf)
            for event in events:
                out.write(json.dumps(event, separators=(',', ':')) + '\n')
                newest = max(newest, event.get('published', newest))
                seen += 1
            out.flush()
            url = next_link(links)
            if not events or not url:
                break
    # Okta's "since" is inclusive; step one millisecond on so the last event is not collected twice.
    if seen:
        ts = datetime.datetime.strptime(newest, '%Y-%m-%dT%H:%M:%S.%fZ') + datetime.timedelta(milliseconds=1)
        newest = ts.strftime('%Y-%m-%dT%H:%M:%S.') + f'{ts.microsecond // 1000:03d}Z'
    tmp = state_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'since': newest}, f)
    os.replace(tmp, state_path)


if __name__ == '__main__':
    main()
