#!/usr/bin/env python3
"""Collect Bitwarden organisation events into a JSON-lines file for the Wazuh agent (rules/234400-bitwarden.xml).

UK Cyber Defence, 2026-12-05 (UTC). MIT licence (see LICENSE).

Each run obtains a token for the organisation's API key, reads GET /public/events for the period since the last run,
follows the continuation token, and appends the events, oldest first, one JSON object per line. Bitwarden events
carry IDs rather than names, so each event gains "bitwarden_log": "event", "bw_event" (the event type's name),
"bw_actor" and "bw_member" (e-mail addresses looked up from /public/members). Run it every minute or two from a
systemd timer, or from the agent:

    <wodle name="command">
      <disabled>no</disabled>
      <tag>bitwarden</tag>
      <command>/usr/bin/python3 /var/ossec/integrations/bitwarden_events.py --config /etc/bitwarden-collector/bitwarden.conf</command>
      <interval>2m</interval>
      <ignore_output>yes</ignore_output>
      <run_on_start>yes</run_on_start>
    </wodle>
    <localfile>
      <log_format>json</log_format>
      <location>/var/log/bitwarden/events.json</location>
    </localfile>

The configuration file holds key=value lines and must not be readable by group or others:
    region=us                                          (us, eu, or self for a self-hosted server)
    base_url=https://vault.example.com                 (self-hosted only)
    credentials_file=/etc/bitwarden-collector/credentials   (client_id=organization.... and client_secret=..., 0600)
    output=/var/log/bitwarden/events.json

Use the organisation API key from Admin Console, Settings, Organization info (it reads events and members). The
secrets and token are never written out, only Bitwarden's hosts (or the configured self-hosted host) are contacted,
and redirects are refused.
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

NAME = 'bitwarden_events'
HOSTS = {'us': ('https://identity.bitwarden.com', 'https://api.bitwarden.com'),
         'eu': ('https://identity.bitwarden.eu', 'https://api.bitwarden.eu')}
FIRST_RUN_LOOKBACK = datetime.timedelta(hours=1)
MAX_PAGES = 100
EVENTS = {
    1000: 'User_LoggedIn', 1001: 'User_ChangedPassword', 1002: 'User_Updated2fa', 1003: 'User_Disabled2fa',
    1004: 'User_Recovered2fa', 1005: 'User_FailedLogIn', 1006: 'User_FailedLogIn2fa', 1007: 'User_ClientExportedVault',
    1008: 'User_UpdatedTempPassword', 1009: 'User_MigratedKeyToKeyConnector', 1100: 'Cipher_Created',
    1101: 'Cipher_Updated', 1102: 'Cipher_Deleted', 1103: 'Cipher_AttachmentCreated', 1104: 'Cipher_AttachmentDeleted',
    1105: 'Cipher_Shared', 1106: 'Cipher_UpdatedCollections', 1107: 'Cipher_ClientViewed',
    1108: 'Cipher_ClientToggledPasswordVisible', 1109: 'Cipher_ClientToggledHiddenFieldVisible',
    1110: 'Cipher_ClientToggledCardCodeVisible', 1111: 'Cipher_ClientCopiedPassword',
    1112: 'Cipher_ClientCopiedHiddenField', 1113: 'Cipher_ClientCopiedCardCode', 1114: 'Cipher_ClientAutofilled',
    1115: 'Cipher_SoftDeleted', 1116: 'Cipher_Restored', 1117: 'Cipher_ClientToggledCardNumberVisible',
    1300: 'Collection_Created', 1301: 'Collection_Updated', 1302: 'Collection_Deleted', 1400: 'Group_Created',
    1401: 'Group_Updated', 1402: 'Group_Deleted', 1500: 'OrganizationUser_Invited', 1501: 'OrganizationUser_Confirmed',
    1502: 'OrganizationUser_Updated', 1503: 'OrganizationUser_Removed', 1504: 'OrganizationUser_UpdatedGroups',
    1505: 'OrganizationUser_UnlinkedSso', 1506: 'OrganizationUser_ResetPassword_Enroll',
    1507: 'OrganizationUser_ResetPassword_Withdraw', 1508: 'OrganizationUser_AdminResetPassword',
    1509: 'OrganizationUser_ResetSsoLink', 1510: 'OrganizationUser_FirstSsoLogin', 1511: 'OrganizationUser_Revoked',
    1512: 'OrganizationUser_Restored', 1600: 'Organization_Updated', 1601: 'Organization_PurgedVault',
    1602: 'Organization_ClientExportedVault', 1603: 'Organization_VaultAccessed', 1604: 'Organization_EnabledSso',
    1605: 'Organization_DisabledSso', 1606: 'Organization_EnabledKeyConnector',
    1607: 'Organization_DisabledKeyConnector', 1608: 'Organization_SponsorshipsSynced', 1700: 'Policy_Updated',
    1800: 'ProviderUser_Invited', 1801: 'ProviderUser_Confirmed', 1802: 'ProviderUser_Updated',
    1803: 'ProviderUser_Removed', 1900: 'ProviderOrganization_Created', 1901: 'ProviderOrganization_Added',
    1902: 'ProviderOrganization_Removed', 1903: 'ProviderOrganization_VaultAccessed', 2000: 'OrganizationDomain_Added',
    2001: 'OrganizationDomain_Removed', 2002: 'OrganizationDomain_Verified', 2003: 'OrganizationDomain_NotVerified',
    2100: 'Secret_Retrieved',
}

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
    for key in ('credentials_file', 'output'):
        if not conf.get(key):
            fail(f'{key} missing from the configuration')
    region = conf.get('region', 'us')
    if region == 'self':
        base = urllib.parse.urlparse(conf.get('base_url', ''))
        if base.scheme != 'https' or not base.hostname:
            fail('base_url must be the https URL of the self-hosted server')
        identity, api = f'https://{base.netloc}/identity', f'https://{base.netloc}/api'
    elif region in HOSTS:
        identity, api = HOSTS[region]
    else:
        fail('region must be us, eu or self')
    creds = key_values(conf['credentials_file'])
    if not creds.get('client_id', '').startswith('organization.') or not creds.get('client_secret'):
        fail('an organisation client_id (organization....) and client_secret are needed')
    data = urllib.parse.urlencode({'grant_type': 'client_credentials', 'scope': 'api.organization',
                                   'client_id': creds['client_id'], 'client_secret': creds['client_secret']}).encode()
    token = open_json(urllib.request.Request(f'{identity}/connect/token', data=data, method='POST', headers={
        'Content-Type': 'application/x-www-form-urlencoded'})).get('access_token')
    if not token:
        fail('no access token returned')
    headers = {'Authorization': f'Bearer {token}', 'Accept': 'application/json',
               'User-Agent': 'uk-cyber-defence-wazuh-bitwarden-collector/1.0'}
    members = open_json(urllib.request.Request(f'{api}/public/members', headers=headers)).get('data') or []
    by_user = {m.get('userId'): m.get('email') for m in members if m.get('userId')}
    by_member = {m.get('id'): m.get('email') for m in members if m.get('id')}
    os.umask(0o027)
    state_path = conf['output'] + '.state'
    state = load_state(state_path)
    now = datetime.datetime.now(datetime.timezone.utc)
    last = when(state['last']) if state.get('last') else now - FIRST_RUN_LOOKBACK
    params = {'start': last.strftime('%Y-%m-%dT%H:%M:%S.%fZ'), 'end': now.strftime('%Y-%m-%dT%H:%M:%S.%fZ')}
    records = []
    for _ in range(MAX_PAGES):
        body = open_json(urllib.request.Request(f'{api}/public/events?' + urllib.parse.urlencode(params),
                                                headers=headers))
        records += body.get('data') or []
        if not body.get('continuationToken'):
            break
        params['continuationToken'] = body['continuationToken']
    for r in records:
        r['bw_event'] = EVENTS.get(r.get('type'), str(r.get('type')))
        r['bw_actor'] = by_user.get(r.get('actingUserId'), '')
        r['bw_member'] = by_member.get(r.get('memberId'), '')
    with open(conf['output'], 'a', encoding='utf-8') as out:
        newest, seen = write_new(out, records, last, set(state.get('seen', [])), lambda r: r.get('date'),
                                 {'bitwarden_log': 'event'})
    save_state(state_path, {'last': newest.isoformat(), 'seen': sorted(seen)})


if __name__ == '__main__':
    main()
