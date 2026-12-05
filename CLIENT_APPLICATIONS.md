# Rules for Common Applications in Client Estates

These rules cover applications that UK Cyber Defence's managed clients run but that neither the stock Wazuh ruleset nor this repository covered before 2026-12-05. The products were chosen from vulnerability-scan data across the client estates. They fall into four groups:

- **Remote access tools**, which attackers use to get in and stay in.
- **Backup and storage systems**, which attackers go for before they encrypt anything.
- **Server management controllers**, which give full control of a server below its operating system.
- **Identity and security services.**

No client is named here; client-specific tuning belongs in the private repository.

The rules use IDs 231000 to 231999, 100 per product. Log formats and event IDs come from the vendors' own documentation and, for the remote access tools, from published forensic references; each file's header names its sources. The rules are UK Cyber Defence's own work, under the repository's MIT licence.

## What Each File Covers

| Product | Rules | Decoder | Main detections |
|---|---|---|---|
| Remote access tools | `rules/231000-remote_access_tools.xml` | `decoders/remote_access_tools_decoders.xml`, stock event channel | Remote access or RMM tool installed as a Windows service (10), from about 40 products, by service name or binary. ScreenConnect sessions (7), commands (8), file transfers (8) and command bursts (11). RealVNC sessions on Windows and Linux, and failed sign-ins with a password-guessing rule (10). Splashtop sessions, files copied off the computer (9) and bulk copying (10). LogMeIn host events. TeamViewer incoming sessions (7) and file transfers (8). AnyDesk incoming sessions (7) with the remote address, and repeated rejections (10). |
| Veeam Backup & Replication | `rules/231100-veeam.xml` | stock event channel | Malware found in backups (12). Failed attempts to delete immutable backups (12). Restore points deleted (9), and ten within ten minutes (13). Jobs, repositories or storage deleted (10). Tape erase jobs (12). Encryption passwords deleted (10). MFA or four-eyes authorisation disabled (12). Malware detection weakened (10). User and role changes (8). Failed jobs (7). |
| NetApp ONTAP | `rules/231200-netapp_ontap.xml` | `decoders/netapp_ontap_decoders.xml` | Failed sign-ins (5) and repeated failures (10). Volumes, snapshots or SnapMirror relationships deleted or taken offline, over the CLI or REST (10). Autonomous Ransomware Protection disabled (12) or raising an event (12). Audit log forwarding changed (10). Accounts and roles changed (8). Diagnostic privilege or the system shell used (7). |
| Nutanix Prism | `rules/231300-nutanix.xml` | `decoders/nutanix_decoders.xml` | Every audited change (3). Deletions (6). Snapshot, protection-domain and recovery-plan deletions (10). Account and authentication changes (8). Failed sign-ins (5) and repeated failures (10). |
| Dell iDRAC | `rules/231400-idrac.xml` | `decoders/idrac_decoders.xml` | Sign-ins (4) and failed sign-ins (5) with source and interface. iDRAC blocking an address after repeated failures (10) and our own burst rule (10). Configuration changes, firmware updates, and critical and warning hardware events. |
| HPE iLO | `rules/231500-ilo.xml` | `decoders/ilo_decoders.xml` | Sign-ins and failed sign-ins, iLO's own repeated-failure warning (10), user account changes (8), firmware updates (7), power changes and cleared logs. |
| Okta | `rules/231600-okta.xml` | Wazuh's JSON decoder; collector `tools/collectors/okta_system_log.py` | Failed sign-ins and password guessing per source (10). MFA failures and MFA fatigue per user (10). Lockouts. Suspicious-activity reports and ThreatInsight detections (12). MFA factors reset (10). Administrator privileges granted (12). API tokens created (10). Identity providers added (12). Sign-on, MFA policies and network zones changed (10). Session impersonation (9). |
| Cisco Duo | `rules/231700-duo.xml` | Wazuh's JSON decoder; Duo's DuoLogSync | Successful and denied authentications. Pushes reported as fraud (12). Repeated denials per user (10). Sign-ins with bypass codes (8). Administrator sign-in failures and lockouts (10), bypass codes created (10), administrator, policy and integration changes. |
| Cisco Umbrella | `rules/231800-cisco_umbrella.xml` | Wazuh's AWS module | Blocked DNS requests (4). Blocks for malware, phishing, command and control, cryptomining or DNS tunnelling (10). Risky allowed domains (7). Repeated blocks per identity (10). Malicious files found by the secure web gateway (12). |
| Bitdefender GravityZone | `rules/231900-gravityzone.xml` | `decoders/CEF_decoders.xml` | Malware detected (10), and malware that was not removed (13). Advanced Threat Control, HyperDetect, sandbox and EDR incidents (12). Ransomware mitigation (13). Network attack defence and Exchange malware (10). Anti-phishing and data protection blocks (6). High and very high severity events by the vendor's own rating. |

`rules/200930-duo.xml` is retired. Its single level-3 rule logged every Duo authentication alike, and only when the events arrived with the location `duo_auth_logs`. `rules/231700-duo.xml` replaces it.

## What Each Client Needs

The rules only fire once the logs reach Wazuh. Each client therefore needs the collection set up for the products it runs. The settings below go in the agent's `ossec.conf` or in the shared `agent.conf` of the client's agent group, usually `Windows_<shortcode>` or `Linux_<shortcode>`.

**Remote access tools (Windows).** The service-install rules use the System log, which the agent collects by default, so they work at once. ScreenConnect, RealVNC and LogMeIn write to the Application log, which is also collected by default. Splashtop has its own channels:

```xml
<localfile><location>Splashtop-Splashtop Streamer-Remote Session/Operational</location><log_format>eventchannel</log_format></localfile>
<localfile><location>Splashtop-Splashtop Streamer-Status/Operational</location><log_format>eventchannel</log_format></localfile>
```

TeamViewer and AnyDesk write to text files:

```xml
<localfile><location>C:\Program Files\TeamViewer\Connections_incoming.txt</location><log_format>syslog</log_format></localfile>
<localfile><location>C:\Program Files (x86)\TeamViewer\Connections_incoming.txt</location><log_format>syslog</log_format></localfile>
<localfile><location>C:\ProgramData\AnyDesk\connection_trace.txt</location><log_format>syslog</log_format></localfile>
<localfile><location>C:\ProgramData\AnyDesk\ad_svc.trace</location><log_format>syslog</log_format></localfile>
```

Where a client uses one of these tools legitimately, the service-install rules still raise it once when the tool is installed. Add a level-0 child rule for that tool's service name to the client's rules in the private repository, so that later reinstalls of the approved tool stay quiet and any other tool still raises an alert.

**Veeam Backup & Replication.** Collect the Veeam channel on the backup server:

```xml
<localfile><location>Veeam Backup</location><log_format>eventchannel</log_format></localfile>
```

**NetApp ONTAP, Nutanix, Dell iDRAC and HPE iLO.** All four send syslog to a collector: the Wazuh manager's remote syslog listener, or an rsyslog server whose files a Wazuh agent reads.

- **ONTAP:** forward the audit log with `cluster log-forwarding create -destination <collector> -protocol tcp-encrypted`, and enable auditing of the commands you need with `security audit modify`.
- **Nutanix:** in Prism Central, go to Syslog Server and choose the Audit data source.
- **iDRAC:** remote syslog needs an Enterprise or Datacenter licence. Set it under Settings, Remote Syslog, and tick "Remote System Log" for the alert categories you want.
- **iLO:** set it under Security, Remote Syslog.

**Okta.** Install `tools/collectors/okta_system_log.py`; its header has the configuration. It needs an API token for a read-only administrator, kept in a file with mode 0600. It refuses any URL that is not an HTTPS Okta domain. Run it every minute from the agent's `command` wodle or a systemd timer, and read its output with `log_format` `json`.

**Cisco Duo.** Run Duo's DuoLogSync with the authentication and administrator logs written as JSON to a file. Read the file with `log_format` `json`.

**Cisco Umbrella.** Use Wazuh's AWS module with `<bucket type="cisco_umbrella">`, pointed at the Umbrella log bucket, with the `dnslogs` prefix and, if the client uses the secure web gateway, `proxylogs`.

**Bitdefender GravityZone.** Configure the Event Push Service in CEF format and deliver it as syslog with Bitdefender's CEF connector. The events arrive as `CEF:0|Bitdefender|GravityZone|...`.

## Confidence and Limits

Some formats are taken from documentation alone, so these rules should be checked against a client's live events when the collection is first switched on.

- **iLO:** HPE does not publish its event log messages as a list, so the rules match the phrases HPE's documentation and support cases show.
- **Nutanix:** Nutanix does not publish its audit identifiers, so the rules key on the operation type and the default message.
- **Splashtop and LogMeIn:** the event IDs come from forensic write-ups rather than vendor references.
- **TeamViewer:** some versions write `Connections_incoming.txt` in UTF-16. If those lines arrive garbled, the TeamViewer rules will not fire.

Arcserve and iBoss were in scope but have no rules. Arcserve does not document its Windows event IDs publicly in a form that can be checked. iBoss sends CEF, which the generic CEF rules (101345 to 101347) already raise by the vendor's severity.

## Testing

`wazuh-analysisd -t` passes, and `tools/check-duplicates.py` finds no duplicates across both repositories.

On a Wazuh 4.14 test manager, 65 text and JSON sample lines covered every non-Windows rule, and all of them reached the expected rule. The samples included:

- the ONTAP sign-in banner, which correctly stays at level 0;
- GravityZone events with spaces in file paths;
- a CEF event from another vendor, which still reaches the generic CEF rules.

Thirty-one Windows events were then sent through the manager's event queue: service installations, ScreenConnect, RealVNC, Splashtop, LogMeIn and Veeam. All of them reached the expected rule. They included an ordinary service installation that correctly stays at stock rule 61138, and a successful Veeam job that correctly raises nothing. All thirteen frequency rules fired when sent a burst of matching events.

Two regression checks compared this branch with the one before it.

- **Existing log sources.** Thirty-four lines produced identical results on both branches. They came from sshd, Postfix, OpenVPN, Apache, nginx, Suricata, AWS CloudTrail, MISP and Maltrail. They also included JSON shaped like Okta or Duo events from other sources, and text shaped like the iDRAC, iLO, TeamViewer and AnyDesk formats.
- **Shared parent rules.** Events built from every existing rule that shares a parent with the new rules gave the same result on both branches, without exception. These covered the stock service-install, Application-log, generic event-channel, AWS, Suricata JSON and generic CEF rules.

Duo's authentication events carry `timestamp` and `event_type`. As a result, the stock Suricata rule 86600 claims them before any JSON rule can, and our catch-all rule 100002 labels them "Suricata Traffic". The Duo rules are therefore children of 86600 at level 0, which Wazuh tries first. Rule 100002 still labels other non-Suricata JSON with those two fields as Suricata traffic; that is left for review.
