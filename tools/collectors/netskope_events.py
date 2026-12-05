#!/usr/bin/env python3
"""Collect Netskope alerts and events into a JSON-lines file for the Wazuh agent (rules/232700-netskope.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run reads Netskope's REST API v2 data export iterators
(https://<tenant>.goskope.com/api/v2/events/dataexport/{alerts,events}/<type>) and appends one JSON object per line
to the output file. Netskope keeps the iterator's position on its side, under the index name in the configuration,
so nothing is collected twice and nothing is missed between runs. Run it every minute or two from a systemd timer,
or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>netskope</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/netskope_events.py --config /etc/netskope-collector/netskope.conf</command>
      <interval>1m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/netskope/events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    tenant_url=https://example.goskope.com
    token_file=/etc/netskope-collector/token     (a REST API v2 token, file mode 0600)
    output=/var/log/netskope/events.json
    index=ukcd_wazuh                             (optional; the iterator name Netskope keeps the position under)
    alert_types=...                              (optional; default: every alert type)
    event_types=audit                            (optional; add "application" for the cloud-app sign-in rules)

Give the token read access to the dataexport endpoints it uses and nothing else. The token is never written to the
output. Only HTTPS URLs on goskope.com are accepted, and redirects are refused, so the token cannot be sent
elsewhere by a mistyped or altered configuration.
"""
import argparse
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_SUFFIX = '.goskope.com'
ALERT_TYPES = ('uba', 'securityassessment', 'quarantine', 'remediation', 'policy', 'malware', 'malsite',
               'compromisedcredential', 'ctep', 'dlp', 'watchlist')
EVENT_TYPES = ('audit', 'application', 'network', 'page', 'incident', 'infrastructure', 'endpoint')
FIRST_RUN_LOOKBACK = 3600
MAX_CALLS_PER_TYPE = 10


def fail(message):
    print(f'netskope_events: {message}', file=sys.stderr)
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


def read_config(path):
    private_file(path)
    conf = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                conf[key.strip()] = value.strip()
    for key in ('tenant_url', 'token_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from {path}')
    url = urllib.parse.urlparse(conf['tenant_url'])
    if url.scheme != 'https' or not url.hostname or not url.hostname.endswith(ALLOWED_SUFFIX):
        fail('tenant_url must be an https URL on goskope.com')
    conf['host'] = url.hostname
    conf['index'] = conf.get('index', 'ukcd_wazuh')
    if not re.fullmatch(r'[A-Za-z0-9_]{1,64}', conf['index']):
        fail('index may only hold letters, digits and underscores')
    conf['alerts'] = _types(conf.get('alert_types'), ALERT_TYPES, ALERT_TYPES)
    conf['events'] = _types(conf.get('event_types'), ('audit',), EVENT_TYPES)
    private_file(conf['token_file'])
    with open(conf['token_file'], encoding='utf-8') as f:
        conf['token'] = f.read().strip()
    if not conf['token']:
        fail('the token file is empty')
    return conf


def _types(value, default, allowed):
    if not value:
        return list(default)
    chosen = [t.strip() for t in value.split(',') if t.strip()]
    for t in chosen:
        if t not in allowed:
            fail(f'unknown type {t}')
    return chosen


def call(conf, kind, typ, operation):
    query = urllib.parse.urlencode({'index': conf['index'], 'operation': operation})
    url = f"https://{conf['host']}/api/v2/events/dataexport/{kind}/{typ}?{query}"
    req = urllib.request.Request(url, headers={'Netskope-Api-Token': conf['token'], 'Accept': 'application/json',
                                               'User-Agent': 'uk-cyber-defence-wazuh-netskope-collector/1.0'})
    for attempt in range(5):
        try:
            with OPENER.open(req, timeout=120) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                time.sleep(min(60, 2 ** attempt * 2))
                continue
            fail(f'Netskope API returned HTTP {e.code} for {kind}/{typ}')
        except urllib.error.URLError:
            time.sleep(2 ** attempt)
    fail('Netskope API unreachable')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--config', required=True)
    args = ap.parse_args()
    conf = read_config(args.config)
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    started = set()
    if os.path.exists(state_path):
        with open(state_path, encoding='utf-8') as f:
            started = set(json.load(f).get('started', []))
    first_op = str(int(time.time()) - FIRST_RUN_LOOKBACK)
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for kind, types in (('alerts', conf['alerts']), ('events', conf['events'])):
            for typ in types:
                # A type collected for the first time starts an hour back, not at the start of Netskope's retention.
                operation = 'next' if f'{kind}/{typ}' in started else first_op
                for _ in range(MAX_CALLS_PER_TYPE):
                    body = call(conf, kind, typ, operation)
                    if not body.get('ok', 1):
                        fail(f'Netskope API refused {kind}/{typ}: {str(body.get("error", ""))[:200]}')
                    records = body.get('result') or []
                    for record in records:
                        if isinstance(record, dict):
                            out.write(json.dumps(record, separators=(',', ':')) + '\n')
                    out.flush()
                    operation = 'next'
                    started.add(f'{kind}/{typ}')
                    if not records:
                        break
                    time.sleep(min(30, max(0, int(body.get('wait_time', 0) or 0))))
    tmp = state_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'started': sorted(started)}, f)
    os.replace(tmp, state_path)

if __name__ == '__main__':
    main()
