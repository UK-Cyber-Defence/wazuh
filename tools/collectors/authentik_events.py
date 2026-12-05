#!/usr/bin/env python3
"""Collect authentik events into a JSON-lines file for the Wazuh agent (rules/233100-authentik.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run pages backwards through https://<authentik>/api/v3/events/events/ from the newest event until it reaches
the events the last run wrote, then appends the new ones, oldest first, one JSON object per line, and records where
it stopped. Run it every minute or two from a systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>authentik</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/authentik_events.py --config /etc/authentik-collector/authentik.conf</command>
      <interval>1m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/authentik/events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    base_url=https://auth.example.com
    token_file=/etc/authentik-collector/token    (an API token for a service account, file mode 0600)
    output=/var/log/authentik/events.json
    ca_file=/etc/ssl/certs/internal-ca.pem       (optional; a private CA for the authentik certificate)

Give the service account a role with only the "Can view Event" permission. authentik is self-hosted, so there is no
fixed domain to check: the collector talks only to the host in base_url, over HTTPS with certificate checks, and
refuses redirects and pagination links to anywhere else. The token is never written to the output or the state file.
"""
import argparse
import datetime
import json
import os
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
PAGE_SIZE = 100
MAX_PAGES = 100


def fail(message):
    print(f'authentik_events: {message}', file=sys.stderr)
    sys.exit(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fail(f'refusing a redirect to {urllib.parse.urlparse(newurl).hostname}')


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
    for key in ('base_url', 'token_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from {path}')
    url = urllib.parse.urlparse(conf['base_url'])
    if url.scheme != 'https' or not url.hostname:
        fail('base_url must be an https URL')
    conf['netloc'] = url.netloc
    context = ssl.create_default_context(cafile=conf.get('ca_file') or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    conf['opener'] = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context))
    private_file(conf['token_file'])
    with open(conf['token_file'], encoding='utf-8') as f:
        conf['token'] = f.read().strip()
    if not conf['token']:
        fail('the token file is empty')
    return conf


def get(conf, page):
    query = urllib.parse.urlencode({'ordering': '-created', 'page': page, 'page_size': PAGE_SIZE})
    req = urllib.request.Request(f"https://{conf['netloc']}/api/v3/events/events/?{query}", headers={
        'Authorization': f"Bearer {conf['token']}", 'Accept': 'application/json',
        'User-Agent': 'uk-cyber-defence-wazuh-authentik-collector/1.0'})
    for attempt in range(5):
        try:
            with conf['opener'].open(req, timeout=60) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                time.sleep(min(60, 2 ** attempt * 2))
                continue
            fail(f'authentik API returned HTTP {e.code}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)
    fail('authentik API unreachable')


def when(ts):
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
    last = when(state.get('last_created')) if state.get('last_created') else \
        datetime.datetime.now(datetime.timezone.utc) - FIRST_RUN_LOOKBACK
    seen = set(state.get('pks_at_last', []))
    new, reached = [], False
    for page in range(1, MAX_PAGES + 1):
        body = get(conf, page)
        for event in body.get('results') or []:
            created = when(event.get('created'))
            if created < last or (created == last and event.get('pk') in seen):
                reached = True
                break
            new.append(event)
        if reached or not (body.get('pagination') or {}).get('next'):
            break
    if not new:
        return
    new.reverse()
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for event in new:
            out.write(json.dumps(event, separators=(',', ':')) + '\n')
    newest = when(new[-1].get('created'))
    pks = {e.get('pk') for e in new if when(e.get('created')) == newest}
    if newest == last:
        pks |= seen
    tmp = state_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'last_created': new[-1].get('created'), 'pks_at_last': sorted(p for p in pks if p)}, f)
    os.replace(tmp, state_path)


if __name__ == '__main__':
    main()
