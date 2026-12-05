#!/usr/bin/env python3
"""Collect Akamai App and API Protector (Kona Site Defender) security events from the SIEM API into a JSON-lines file
for the Wazuh agent (rules/234800-akamai.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run signs a request with Akamai EdgeGrid authentication, reads
GET https://<host>/siem/v1/configs/<config IDs>?offset=<offset saved by the last run>&limit=10000, and appends the
events, one JSON object per line. Akamai sends the attack details as URL-encoded, semicolon-separated base64 values,
so each event gains readable copies: akamai_log ("siem"), ak_client_ip, ak_host, ak_method, ak_path, ak_status,
ak_country, ak_applied_action, ak_rules, ak_messages, ak_tags and ak_actions (lists joined with " | "). Run it every
minute from a systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>akamai</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/akamai_siem.py --config /etc/akamai-collector/akamai.conf</command>
      <interval>1m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/akamai/siem.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    config_ids=12345;67890                     (the security configuration IDs, separated by semicolons)
    credentials_file=/etc/akamai-collector/edgerc   (host=..., client_token=..., client_secret=..., access_token=...,
                                                     as in an .edgerc section; mode 0600)
    output=/var/log/akamai/siem.json

Create the API client in Akamai Control Center with READ-ONLY access to the SIEM API only, and turn on SIEM
integration in each security configuration. The credentials are never written out, only the configured
*.luna.akamaiapis.net host is contacted, and redirects are refused.
"""
import argparse
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

NAME = 'akamai_siem'
LIMIT = 10000
MAX_CALLS = 20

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


def edgegrid(creds, url):
    """EdgeGrid authorisation header for a GET request (Akamai's EG1-HMAC-SHA256 scheme)."""
    parsed = urllib.parse.urlparse(url)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H:%M:%S+0000')
    header = (f"EG1-HMAC-SHA256 client_token={creds['client_token']};access_token={creds['access_token']};"
              f"timestamp={stamp};nonce={uuid.uuid4()};")
    path = parsed.path + (f'?{parsed.query}' if parsed.query else '')
    data = '\t'.join(['GET', parsed.scheme, parsed.netloc, path, '', '', header])
    key = base64.b64encode(hmac.new(creds['client_secret'].encode(), stamp.encode(), hashlib.sha256).digest())
    signature = base64.b64encode(hmac.new(key, data.encode(), hashlib.sha256).digest()).decode()
    return header + f'signature={signature}'


def unpack(value):
    """Akamai's attackData lists: URL-encoded, semicolon-separated, each item base64."""
    out = []
    for item in urllib.parse.unquote(value or '').split(';'):
        try:
            out.append(base64.b64decode(item + '=' * (-len(item) % 4)).decode('utf-8', 'replace') if item else '')
        except ValueError:
            out.append(item)
    return ' | '.join(out)


def readable(event):
    attack = event.get('attackData') or {}
    http = event.get('httpMessage') or {}
    return dict(event, akamai_log='siem', ak_client_ip=attack.get('clientIP', ''), ak_host=http.get('host', ''),
                ak_method=http.get('method', ''), ak_path=urllib.parse.unquote(http.get('path', '')),
                ak_status=str(http.get('status', '')), ak_country=(event.get('geo') or {}).get('country', ''),
                ak_applied_action=attack.get('appliedAction', ''), ak_rules=unpack(attack.get('rules')),
                ak_messages=unpack(attack.get('ruleMessages')), ak_tags=unpack(attack.get('ruleTags')),
                ak_actions=unpack(attack.get('ruleActions')))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--config', required=True)
    conf = key_values(ap.parse_args().config)
    for key in ('config_ids', 'credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from the configuration')
    if not re.fullmatch(r'\d+(?:;\d+)*', conf['config_ids']):
        fail('config_ids must be numeric IDs separated by semicolons')
    creds = key_values(conf['credentials_file'])
    for key in ('host', 'client_token', 'client_secret', 'access_token'):
        if not creds.get(key):
            fail(f'{key} is needed in the credentials file')
    host = creds['host'].replace('https://', '').rstrip('/')
    if not re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.luna\.akamaiapis\.net', host):
        fail('host must be an Akamai API host on luna.akamaiapis.net')
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    state = load_state(state_path)
    offset = state.get('offset')
    with open(conf['output'], 'a', encoding='utf-8') as out:
        for _ in range(MAX_CALLS):
            params = {'limit': LIMIT}
            if offset:
                params['offset'] = offset
            else:
                params['from'] = int(time.time()) - 3600  # first run: the last hour
            url = f"https://{host}/siem/v1/configs/{urllib.parse.quote(conf['config_ids'], safe='')}?" + \
                urllib.parse.urlencode(params)
            req = urllib.request.Request(url, headers={'Authorization': edgegrid(creds, url),
                                                       'User-Agent': 'uk-cyber-defence-wazuh-akamai-collector/1.0'})
            count, context, reset = 0, None, False
            for attempt in range(5):
                try:
                    with OPENER.open(req, timeout=120) as resp:
                        lines = resp.read().decode('utf-8').splitlines()
                    break
                except urllib.error.HTTPError as e:
                    if e.code == 429 or e.code >= 500:
                        time.sleep(min(60, 2 ** attempt * 2))
                        continue
                    if e.code == 416 and offset:
                        # The saved offset has expired (older than Akamai keeps); start again from the last hour.
                        offset, lines, reset = None, [], True
                        break
                    fail(f'Akamai SIEM API returned HTTP {e.code}')
                except urllib.error.URLError:
                    time.sleep(2 ** attempt)
            else:
                fail('Akamai SIEM API unreachable')
            if reset:
                continue
            for line in lines:
                if not line.strip():
                    continue
                record = json.loads(line)
                if 'attackData' in record or 'httpMessage' in record:
                    out.write(json.dumps(readable(record), separators=(',', ':')) + '\n')
                    count += 1
                elif 'offset' in record:
                    context = record
            out.flush()
            if context and context.get('offset'):
                offset = context['offset']
            if count < LIMIT:
                break
    save_state(state_path, {'offset': offset})


if __name__ == '__main__':
    main()
