# Rules for Common Applications in Client Estates

These rules cover applications that UK Cyber Defence's managed clients run but that neither the stock Wazuh ruleset nor this repository covered before 2026-12-05. The products were chosen from vulnerability-scan data across the client estates. They fall into four groups:

- **Remote access tools**, which attackers use to get in and stay in.
- **Backup and storage systems**, which attackers go for before they encrypt anything.
- **Server management controllers**, which give full control of a server below its operating system.
- **Identity and security services.**

No client is named here; client-specific tuning belongs in the private repository.

The rules use IDs 231000 to 235299, 100 per product. SentinelOne, Zscaler and Apache Tomcat (232000 to 232299) were added later on 2026-12-05, followed by Carbon Black Cloud, Cortex XDR, Malwarebytes and Kaspersky Security Center (232300 to 232699), and then by Netskope and the identity and privileged-access products OneLogin, JumpCloud, Keycloak, authentik, CyberArk, Teleport and AD FS (232700 to 233499), and then by Jamf, PRTG, Infoblox, Zoom, Dropbox and Keeper (233500 to 234099), and by Slack, Salesforce, Box, Bitwarden and LastPass (234100 to 234599), and by Traefik, Caddy, Akamai, Rspamd, SpamAssassin, CrowdSec and Fail2ban (234600 to 235299). Rules for attacks on Microsoft IIS and ASP.NET (235300 to 235399) were added on 2026-12-23, from the published reports on NemesIIS and iis2bleed. Log formats and event IDs come from the vendors' own documentation and, for the remote access tools, from published forensic references; each file's header names its sources. The rules are UK Cyber Defence's own work, under the repository's MIT licence.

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
| SentinelOne | `rules/232000-sentinelone.xml` | `decoders/sentinelone_decoders.xml`, `decoders/CEF_decoders.xml` | Active threats not mitigated (12), and three or more within ten minutes (13). Failed mitigations (12). Suspicious activity (10). Threats mitigated (8), resolved (5) or marked benign by a console user (7). Agents uninstalled or disabled (12), uninstall requests and approvals, decommissioning and passphrase requests (10). Anti-tamper changes (12). Protection policy changes, hashes allowed and exclusions added (10). Console sign-ins (3), failed sign-ins (6) and repeated failures (10), console users added (8), two-factor settings changed (10). Remote Shell (8), remote scripts (7) and file fetches (6). Every other console activity is kept at level 3. |
| Zscaler Internet Access | `rules/232100-zscaler.xml` | Wazuh's JSON decoder; NSS feed formats below | Web: a threat allowed (12), command-and-control traffic whether blocked or not (12), threats and phishing blocked (10), five or more threats blocked for one user (12), DLP blocks (8) and DLP records (6). Firewall: a threat allowed (12), command-and-control traffic (12), intrusion prevention blocks (10). Admin audit: sign-ins (3), failed sign-ins (6) and repeated failures from one address (10), administrator and role changes (8), API key and authentication changes (10), security policy changes (6) and deletions (10). |
| Apache Tomcat | `rules/232200-tomcat.xml` | `decoders/tomcat_decoders.xml`; Wazuh's web-accesslog decoder | Web applications deployed through the Manager application, seen in the access log (12) and the server log (10). Applications appearing while Tomcat runs (8). JSP pages or session files uploaded with HTTP PUT, CVE-2017-12617 and CVE-2025-24813 (12). Failed Manager sign-ins (5), password guessing (10) and attempts on locked accounts (10). Manager commands (8). AJP connector listening on every interface, CVE-2020-1938 (7). Server errors (5), starts and stops (3). |
| Carbon Black Cloud | `rules/232300-carbon_black_cloud.xml` | Wazuh's JSON decoder; Carbon Black's `cbc-syslog` connector | Known or suspected malware that ran while the policy was not applied (13). Alerts by Carbon Black's severity: 8 to 10 (12), 5 to 7 (10), 1 to 4 (6). Ransomware behaviour such as deleting shadow copies (12). Attempts to stop or tamper with the sensor (12). Five or more alerts of severity 5 or above on one device within ten minutes (12). Console audit: failed sign-ins (6) and five from one address (10); sensors put in bypass, uninstalled or deregistered (10); policies deleted or applications added to the approved list (10); API keys and connectors (8); users, roles and sign-in settings (8); policy changes (6); records Carbon Black flags (8); sign-ins and everything else (3). |
| Cortex XDR | `rules/232400-cortex_xdr.xml` | `decoders/CEF_decoders.xml`, `decoders/cef_raw_decoders.xml` | High-severity alerts that were not prevented (13) or were (12). Medium (10), low (6) and unknown-severity alerts (5). Ransomware and impact alerts (13). Credential theft such as LSASS dumping (12). Five or more medium or high alerts on one host within ten minutes (12). Management audit: failed sign-ins (6) and five for one user (10); exclusions added or protection disabled (10); endpoints deleted, disabled or released from isolation (10); API keys (8); users, roles and single sign-on (8); policy changes (6); everything else (3). Agent audit: agents uninstalled, stopped or tampered with (12); everything else (3). |
| Malwarebytes / ThreatDown Nebula | `rules/232500-malwarebytes.xml` | `decoders/CEF_decoders.xml`, `decoders/cef_raw_decoders.xml` | Ransomware (12). Malware found but not removed (10), and malware quarantined, blocked or deleted (8). Exploits (10). Remote intrusion such as RDP brute force (10). EDR suspicious activity (10), or critical and high (12). Detections restored from quarantine (8). Potentially unwanted programs and modifications (5). Websites blocked (4). Five or more detections on one device within ten minutes (12). Everything else (3). |
| Kaspersky Security Center | `rules/232600-kaspersky_ksc.xml` | `decoders/kaspersky_ksc_decoders.xml`, `decoders/CEF_decoders.xml`, `decoders/cef_raw_decoders.xml` | Objects that could not be disinfected (12). Malicious objects detected (10). Network attacks (10). Suspicious objects and dangerous links (8). Protection turned off, stopped or tampered with (12). Five or more detections on one host within ten minutes (12). Objects disinfected, deleted, quarantined or reported (5), and password-protected archives (5). Every other event (3). |
| Netskope | `rules/232700-netskope.xml` | Wazuh's JSON decoder; collector `tools/collectors/netskope_events.py` | Malware that was not blocked (12) or was (8). Compromised credentials (12). IPS signatures not blocked (12) or blocked (8). Malicious sites reached (10) or blocked (5). DLP matches not blocked (10) or blocked (6). Behaviour analytics (8), high or critical (10). Quarantine and watchlist (6), security assessments (5), policy alerts (4). Five or more unblocked threats for one user within ten minutes (12). Admin audit: failed sign-ins (6) and five for one administrator (10); protection weakened, such as steering exceptions or deleted policies (10); administrators, roles, single sign-on and API tokens (8); policy and steering changes (6); everything else (3). Cloud-app sign-in failures (4) and ten for one user (10). |
| OneLogin | `rules/232800-onelogin.xml` | Wazuh's JSON decoder; collector `tools/collectors/onelogin_events.py` | Failed sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Application, RADIUS and API sign-in failures (4). Lockouts (8). MFA pushes denied (6) and three for one user (10). High-risk sign-ins, risk score 70 or more (10). Administrator privileges granted (12) or created, changed and deleted (10). Trusted identity providers (12). One user assuming another (10). API credentials (10). Smart Hooks (10). Policies, account settings and certificates (8). MFA devices removed (8). Passwords changed by an administrator (8). Users, roles and applications (6). Sign-ins and everything else (3). |
| JumpCloud | `rules/232900-jumpcloud.xml` | Wazuh's JSON decoder; collector `tools/collectors/jumpcloud_events.py` | Failed administrator sign-ins (8). Failed user, single sign-on, RADIUS, LDAP and device sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Administrators signing in without MFA (8). Lockouts (6). Administrator accounts changed (10). API keys (10). Identity providers and directory integrations (10). Organisation settings, MFA and policies (8). Deletions (6), new users (5), everything else (3). |
| Keycloak | `rules/233000-keycloak.xml` | `decoders/00-keycloak_decoders.xml` | Failed sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Accounts locked by brute-force protection (8). Failed client authentication (6) and five from one address (10). Impersonation (10). TOTP or credentials removed (8). Admin console sign-ins (5). Other errors (4). Admin events: identity providers (10), authentication flows and required actions (10), client secrets and credentials (10), roles and group membership granted (8), passwords reset by an administrator (8), realm, client and user federation changes (8), deletions (6), everything else (3). Routine token events are not alerted. |
| authentik | `rules/233100-authentik.xml` | Wazuh's JSON decoder; collector `tools/collectors/authentik_events.py` | Failed sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Suspicious requests (10). Impersonation (10). Secrets viewed (8). API tokens and app passwords (8). MFA devices removed (8). Flows, stages, policies and brands (8). Sources, providers, outposts and certificates (8). Users, groups, roles and applications (6). Passwords set and secrets rotated (5). Errors (5). Sign-ins and everything else (3); routine flow and policy executions are not alerted. |
| CyberArk PAM | `rules/233200-cyberark.xml` | `decoders/CEF_decoders.xml`, `decoders/cef_raw_decoders.xml` | Safe history cleared (12). Users added to built-in Vault groups such as Vault Admins (12). Sign-ins by undefined users (8) and five from one station (10). Users added, group members added and passwords reset (8). Safe owners added or changed (8). Accounts taken out of CPM management (8). Master policy rules and JWT keys (8). CPM verify, change and reconcile failures (6). Ten or more password retrievals by one user within ten minutes (10). SSH key retrievals and file deletions (5). PTA: Golden Ticket, DCSync, pass-the-hash and similar detections (13), severity 8 or more (12), others (10). PSM keystroke, window-title and SQL records are not alerted. |
| Teleport | `rules/233300-teleport.xml` | Wazuh's JSON decoder | Failed sign-ins (5) and five for one user (10). SSH authentication refused on a node (6) and five for one user (10). Recovery codes used (8). Single sign-on connectors (10). Cluster authentication, recording and networking settings, and login rules (10). Roles created or changed (8). Trusted clusters, join tokens, bots and locks removed (8). MFA devices removed (8). Users, role deletions, locks, reset tokens and access lists (6). Access requests approved (6). Root sessions, port and X11 forwarding, and session recordings viewed (5). Sign-ins and everything else (3); high-volume session detail is kept below the alert level. |
| AD FS | `rules/233400-adfs.xml` | Wazuh's event channel decoder | Failed credential validation (5), and fifteen across the farm within five minutes (10). Extranet lockouts (8). Application token failures (4). Other audit failures (4). Federation Service configuration changes (10). Token validation failures (5) and expiring certificates (5) in the admin log. Fresh credential validation (3); token issuance detail is not alerted. |
| Jamf Pro and Jamf Protect | `rules/233500-jamf.xml` | `decoders/00-jamf_pro_decoders.xml`; Wazuh's JSON decoder for Jamf Protect | Jamf Pro access: failed sign-ins (5), eight from one address within two minutes (10) and five for one user (10); failed API token requests (6) and five from one address (10); sign-ins (3). Change management: scripts and extension attributes created or changed, which run as root on every targeted Mac (10); API integrations and roles (10); single sign-on, LDAP and identity providers (10); Jamf Pro accounts and privileges (8); policies and packages (8); configuration profiles, PreStage enrolment, FileVault and recovery lock (6); computers or devices deleted (6) and ten by one person within ten minutes (10); other changes (3); reads are not alerted. Jamf Protect: high (12), medium (10) and low (6) alerts; threat prevention matches (10); informational detections mapped to ATT&CK (4); five medium alerts on one Mac within ten minutes (12); other telemetry is kept below the alert level. |
| PRTG Network Monitor | `rules/233600-prtg.xml` | `decoders/prtg_decoders.xml` | Sensors down (8), the same device down five times within ten minutes (10), and ten sensors down within five minutes across the estate (10). Partly down (6). Warning and unusual (5). Monitoring paused on a working sensor (5). Recoveries, acknowledgements and everything else (3). |
| Infoblox NIOS | `rules/233700-infoblox.xml` | `decoders/0026-infoblox_decoders.xml` | Refused sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Administrators, groups, roles and authentication servers created, changed or deleted (10). Response policy zones, Threat Protection rulesets and logging changed or deleted (10). Zones, networks, views and members deleted (6). Sign-ins and other changes (3); API calls and logouts are not alerted. RPZ blocks (8) and ten from one client within ten minutes (10); RPZ pass-through (3). Threat Protection events not dropped (10), dropped (6), twenty drops for one source within five minutes (10), and DNS tunnelling, exfiltration, DGA or malware categories (12). |
| Zoom | `rules/233800-zoom.xml` | Wazuh's JSON decoder; collector `tools/collectors/zoom_reports.py` | Sign-in and security settings such as SSO, two-factor and allowed domains (10). Administrator and owner roles (10). Other role changes (8). Apps and API credentials (8). Recordings deleted (6) and ten by one person within ten minutes (10). Users removed or deactivated (6). Other account settings (5). Sign-ins and everything else (3); sign-outs are not alerted. |
| Dropbox | `rules/233900-dropbox.xml` | Wazuh's JSON decoder; collector `tools/collectors/dropbox_team_events.py` | Failed sign-ins and SSO errors (5), eight from one address within two minutes (10) and five for one user (10). Administrators signing in as a team member (10). Admin roles (10). Single sign-on settings (10). Team folders or member contents permanently deleted or transferred (10). Ransomware detection or recovery (12). Two-step verification and team password resets (8). Apps linked to the whole team (8). Member exports and sharing-policy changes (6). Content shared outside the team (5). A hundred deletions (10) or two hundred downloads (10) by one person within ten minutes. Everything else (3); previews, views and routine file edits are not alerted. |
| Keeper Security | `rules/234000-keeper.xml` | `decoders/keeper_decoders.xml` | Failed sign-ins, console sign-ins, sign-ins from blocked addresses and invalid two-factor codes (5), eight from one address within two minutes (10) and five for one user (10). Account recovery, master password, e-mail changes and admin password resets (8). Two-factor configuration changes (8). Vault records exported (10). Vault transfers (10). Folders shared outside the company (6). Thirty or more records opened or copied by one user within ten minutes (10). BreachWatch high-risk passwords (6). Admin permissions and roles granted (10). SSO, AD bridge and SCIM changes (10). Role policies (6). Users, roles, device approvals, Secrets Manager clients and PAM configurations (6). Sign-ins and everything else (3). |
| Slack (Enterprise Grid) | `rules/234100-slack.xml` | Wazuh's JSON decoder; collector `tools/collectors/slack_audit_logs.py` | Failed sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Slack anomaly events, such as sign-ins from Tor or an unusual network (10). Admin and owner roles granted (10). Single sign-on, two-factor, session and IP allow-list settings (10). Workspace and user exports, key management and legal holds released (10). Apps installed, approved or given wider scopes (8). Malicious files detected (12). Public file links, channels made public and external sharing invitations (5). Users deactivated, reactivated or signed out by an administrator (5). A hundred file downloads by one user within ten minutes (10). Sign-ins and everything else (3). |
| Salesforce | `rules/234200-salesforce.xml` | Wazuh's JSON decoder; collector `tools/collectors/salesforce_audit.py` | Failed sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Lockouts and frozen users (8). Session, password, network access, single sign-on, certificate, MFA and My Domain settings (10). Administrative permissions such as Modify All Data or Manage Users granted (10). Login-As use (8). Connected apps (8). Other permission set and profile changes (6). Apex classes, triggers, remote sites, CORS and named credentials (6). Users created, deactivated or frozen, and passwords or e-mail addresses changed by an administrator (5). Sign-ins and other setup changes (3). |
| Box | `rules/234300-box.xml` | Wazuh's JSON decoder; collector `tools/collectors/box_admin_events.py` | Failed sign-ins (5), eight from one address within two minutes (10) and five for one user (10). Administrators signing in as another user (10). Box Shield alerts (12). Files marked malicious (12). Abnormal download activity (10). Admin roles changed (10). Legal holds and retention policies removed (10). Applications and their keys (8). Two-step verification turned off (8). Blocked external collaboration and policy violations (6). Users deleted and group or access changes (6). Two hundred downloads (10) or a hundred deletions (10) by one user within ten minutes. Sign-ins and everything else (3); routine file and collaboration activity is not alerted. |
| Bitwarden | `rules/234400-bitwarden.xml` | Wazuh's JSON decoder; collector `tools/collectors/bitwarden_events.py` | Failed sign-ins and failed two-step logins (5), eight from one address within two minutes (10) and five for one user (10). Two-step login turned off or recovered (8). Vault exports (10). Organisation vault purged (12). Master passwords reset by an administrator (10). Single sign-on and Key Connector changes (10). Policies and claimed domains (8). Members invited, confirmed, changed, removed or revoked, and group and collection changes (6). Thirty secrets revealed or copied (10) or fifty items deleted (10) by one user within ten minutes. Sign-ins and everything else (3); item views, autofill and Secrets Manager retrievals are not alerted. |
| LastPass | `rules/234500-lastpass.xml` | Wazuh's JSON decoder; collector `tools/collectors/lastpass_events.py` | Failed sign-ins and failed multifactor (5), eight from one address within two minutes (10) and five for one user (10). Administrators made (10). Enterprise API credentials regenerated (10). Policies deleted or multifactor and federation weakened (10). Vault exports (10). Master passwords reset or forced to change by an administrator (8). Admins removed, policies added or edited, accounts and shared folders deleted (6). Master password changes and Admin Console sign-ins (5). Sign-ins and everything else (3). |
| Traefik | `rules/234600-traefik.xml` | Wazuh's JSON decoder | Attack patterns in the request path (SQL injection, path traversal, Log4Shell, script and command injection, requests for .env, .git, wp-config.php and similar) answered with a 2xx status (10) or refused (6), and ten from one address within two minutes (10). Scanning tools named in the User-Agent (6). Ten refused authentications (401) from one address within two minutes (10). Forty not-found responses to one address within two minutes (10). Thirty server errors for one host within two minutes (8). Single 401s are kept at level 4, single 404s and 5xx at level 1. |
| Caddy | `rules/234700-caddy.xml` | Wazuh's JSON decoder | The same detections as Traefik, on Caddy's access log, keyed on `request.client_ip` and `request.host`. |
| Akamai | `rules/234800-akamai.xml` | Wazuh's JSON decoder; collector `tools/collectors/akamai_siem.py` | Web attacks that Akamai only alerted on and did not block (10). Blocked web attacks (5), and twenty from one address within two minutes (10). Rate control and denial-of-service protection (6). Bot detections (4). Other security events (3). |
| Rspamd | `rules/234900-rspamd.xml` | `decoders/00-rspamd_decoders.xml` | Malware found by an antivirus module (10). Spam sent by an authenticated local user, a sign of a compromised mailbox (12), and ten from one user within ten minutes (13). Phishing links (8) and dangerous attachments such as double extensions (8). Controller password failures (8), and five within five minutes (10). Other results (2). |
| SpamAssassin | `rules/235000-spamassassin.xml` | `decoders/spamassassin_decoders.xml` | Phishing and malware link tests in a result (6). Connections refused from hosts spamd does not allow (6), and ten from one address within five minutes (10). spamd being killed or running as root (6). Other results (2). |
| CrowdSec | `rules/235100-crowdsec.xml` | Wazuh's JSON decoder | Exploitation scenarios such as CVE and exploit names (10). Web attack scenarios (8). Brute force (6), and the same address brute-forcing three or more machines within fifteen minutes (10). Scanning (5). Other scenarios (4). Alerts from scenarios in simulation mode (3). |
| Fail2ban | `rules/235200-fail2ban.xml` | `decoders/00-fail2ban_decoders.xml` | Bans (4), the same address banned three times within an hour (10), and thirty bans within ten minutes (10). A jail stopped (8) and Fail2ban shutting down (8), since the service it protected is then uncovered. Errors (5). Notices and warnings (3). Unbans, finds and restored bans are decoded and kept at level 0. |
| Microsoft IIS and ASP.NET attacks | `rules/235300-iis_aspnet_attacks.xml` | stock web access log and Windows event channel decoders | Adds to the Wazuh article's NemesIIS rules (`rules/145700-nemesiis_iis.xml`). In the IIS log: the NemesIIS request shapes (cookieless token with path padding, Unicode quotation mark and line separator, injected VB.NET fragments) (10 to 13), requests for the attackers' command-output file (12, or 14 when it was served) and web shell names (13), requests from reported addresses (10), and for iis2bleed a configuration file asked for by its 8.3 short name (8) and a 206 answer to it (14) or to the same client soon after (12). On the server: the IIS worker starting MSBuild (13) or a discovery or download tool (12), from Sysmon or from Security event 4688; command lines, files, scheduled tasks and the `nmsadm` account named in the reports (13, 14); the worker writing a page, script or program (12); `.sorry` files (14); connections and DNS lookups to reported infrastructure (13); ViewState integrity failures (5) and a burst of them (10). An exploitation request followed within five minutes by a child process of the worker on the same server is level 15. |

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

**SentinelOne.** In the management console, go to Settings, Integrations, Syslog, enter the collector (the Wazuh manager's remote syslog listener, or an rsyslog server whose files a Wazuh agent reads) and choose CEF2 or CEF as the format, with TLS where the collector supports it. Then go to Settings, Notifications and tick Syslog for every notification type: the console only sends what is ticked there. Both formats decode, with or without a syslog header in front.

**Zscaler Internet Access.** In the ZIA Admin Portal, add an NSS feed (or a Cloud NSS feed to an HTTPS listener) for each of the three log types, with the feed output type Custom (JSON for Cloud NSS) and the formats below, so that every record is one JSON object tagged with its `sourcetype`. Feed the records to Wazuh as syslog or as a file read with `log_format` `json`. Use the hex-encoded variables (`elogin`, `ehost`, `efilename`, `ethreatname`) as shown, so that a quote in a user name or file name cannot break the JSON.

Web logs:

```
{"sourcetype":"zscalernss-web","event":{"time":"%s{time}","login":"%s{elogin}","cltip":"%s{cip}","host":"%s{ehost}","action":"%s{action}","reason":"%s{reason}","urlcategory":"%s{urlcat}","threatname":"%s{threatname}","malwarecategory":"%s{malwarecat}","malwareclass":"%s{malwareclass}","threatseverity":"%s{threatseverity}","dlpengine":"%s{dlpeng}","dlpdictionary":"%s{dlpdict}","filename":"%s{efilename}","sha256":"%s{filesha}","devicehostname":"%s{devicehostname}"}}
```

Firewall logs:

```
{"sourcetype":"zscalernss-fw","event":{"datetime":"%s{time}","login":"%s{elogin}","csip":"%s{csip}","cdip":"%s{cdip}","cdport":"%d{cdport}","cdfqdn":"%s{cdfqdn}","nwapp":"%s{nwapp}","rule":"%s{rulelabel}","ipsrule":"%s{ipsrulelabel}","action":"%s{action}","threatname":"%s{ethreatname}","threatcat":"%s{threatcat}"}}
```

Admin audit logs:

```
{"sourcetype":"zscalernss-audit","event":{"time":"%s{time}","recordid":"%d{recordid}","action":"%s{action}","category":"%s{category}","subcategory":"%s{subcategory}","resource":"%s{resource}","interface":"%s{interface}","adminid":"%s{adminid}","clientip":"%s{clientip}","result":"%s{result}","errorcode":"%s{errorcode}"}}
```

**Apache Tomcat.** On each Tomcat server, read the server log and the access log. On Linux, with Tomcat in `/opt/tomcat` (adjust the path; package installs use `/var/log/tomcat10`, `/var/log/tomcat9` and so on):

```xml
<localfile><location>/opt/tomcat/logs/catalina.out</location><log_format>syslog</log_format></localfile>
<localfile><location>/opt/tomcat/logs/localhost.%Y-%m-%d.log</location><log_format>syslog</log_format></localfile>
<localfile><location>/opt/tomcat/logs/localhost_access_log.%Y-%m-%d.txt</location><log_format>apache</log_format></localfile>
```

On Windows, read `catalina.<date>.log`, `localhost.<date>.log` and `localhost_access_log.<date>.txt` from Tomcat's `logs` folder the same way. Keep Tomcat's default `OneLineFormatter` for the server logs and the default common or combined pattern for the access log.

**Carbon Black Cloud.** Install Carbon Black's syslog connector, `cbc-syslog` 2.x (MIT-licensed, published by Broadcom), on a Linux host with the Wazuh agent. In its TOML configuration set `output_format = "json"`, `output_type = "file"` and `file_path` to a directory of its own, and set `alerts_enabled = true` and `audit_logs_enabled = true` for the client's organisation. The connector writes one file per minute into that directory, which the agent reads with a wildcard:

```xml
<localfile><location>/var/log/cbc-syslog/*.txt</location><log_format>json</log_format></localfile>
```

Run the connector from cron as an unprivileged user, keep its configuration file readable only by that user, and give the API key it uses (type **Custom**) only the read permissions it needs: `org.alerts` READ and `org.audits` READ. The rules need the alert keys `org_key`, `reason_code`, `severity`, `device_name` and `reason`, and the audit keys `orgName`, `loginName`, `clientIp`, `description` and `flagged`, which the connector's JSON output passes through unchanged from Carbon Black's APIs. Clean old files out of the directory with a daily job.

**Cortex XDR.** In Cortex XDR, add a syslog server under **Settings → Configurations → Integrations → External Applications**, pointing at the Wazuh manager or a relay over TCP with TLS, and forward the Alerts, Management Audit Logs and Agent Audit Logs notifications to it. Cortex XDR sends RFC 5424 syslog; let it reach the manager unchanged, through `remote` syslog on the manager or a relay that does not rewrite the header:

```xml
<remote><connection>syslog</connection><port>6514</port><protocol>tcp</protocol><allowed-ips>CORTEX_EGRESS_RANGE</allowed-ips></remote>
```

Only allow Cortex XDR's published egress addresses for the client's region.

**Malwarebytes / ThreatDown Nebula.** In Nebula, add a syslog communication endpoint (**Settings → Syslog logging**), install the endpoint on a Windows host that can reach the Wazuh manager or a relay, and choose CEF. Send detections, and EDR suspicious activity where the client has EDR. Nebula's own severity setting does not affect the rules.

**Kaspersky Security Center.** In the Administration Server's properties, open **SIEM**, turn on automatic export to a syslog server, and choose the **Syslog** format (the rules also accept CEF). Point it at the Wazuh manager or a relay over TCP with TLS, and include the events KSC marks as Critical, Functional failure and Warning. The event type codes are the same in every console language, so a console in another language works unchanged.

**Netskope.** Create a REST API v2 token in the Netskope console (**Settings → Tools → REST API v2**) with read access to the `dataexport` alert and event endpoints only, and run `tools/collectors/netskope_events.py` on a Linux host with the Wazuh agent, using the wodle and `localfile` settings in its header. By default it collects every alert type and the administrator audit log. Add `application` to `event_types` for the cloud-app sign-in rules; application events are numerous, so do it only where the client wants that coverage. Netskope keeps the collector's position under the index name, so the index must stay the same once collection starts.

**OneLogin.** Create an API credential in OneLogin (**Developers → API Credentials**) with the **Read all** scope and run `tools/collectors/onelogin_events.py` the same way. The client ID and secret go in their own file, mode 0600.

**JumpCloud.** Create a JumpCloud administrator with the **Read Only** role, generate its API key, and run `tools/collectors/jumpcloud_events.py` the same way, with `region=eu` for EU tenants. JumpCloud API keys carry the full rights of their administrator, so never use a key that belongs to a full administrator.

**Keycloak.** Keycloak's `jboss-logging` event listener writes failed sign-ins at WARN but successful events at DEBUG, so raise the success level in Keycloak's configuration (`conf/keycloak.conf`, or the matching `--spi-...` options):

```
spi-events-listener-jboss-logging-success-level=info
spi-events-listener-jboss-logging-error-level=warn
```

Then, in each realm's **Realm settings → Events**, check that `jboss-logging` is among the event listeners (it is by default) and switch on **Save admin events**, without which admin events are not passed to the listener. Keep the default plain-text log format, write it to a file (`log=console,file`), and read that file with the agent:

```xml
<localfile><location>/opt/keycloak/data/log/keycloak.log</location><log_format>syslog</log_format></localfile>
```

Lines sent through journald or syslog under the program name `kc.sh`, `kc`, `keycloak` or `java` decode as well. Keycloak's JSON log format is not covered.

**authentik.** Create a service account in authentik, give it a role with only the **Can view Event** permission, create an API token for it, and run `tools/collectors/authentik_events.py` the same way. Set `ca_file` if authentik uses a certificate from a private CA.

**CyberArk PAM.** On each Vault server, in `DBParm.ini`, send the audit records to the Wazuh manager or a relay in CEF using the translator that ships with the Vault:

```
SyslogServerIP=<relay address>
SyslogServerPort=6514
SyslogServerProtocol=TCP
SyslogTranslatorFile=Syslog\Arcsight.sample.xsl
SyslogMessageCodeFilter=0-999
UseLegacySyslogFormat=No
```

Use TLS where the Vault version supports it, and restart the Vault service afterwards. Configure Privileged Threat Analytics' outbound syslog (SIEM) settings to send its detections to the same relay in CEF.

**Teleport.** With the Auth Service's file audit backend (the default for self-hosted clusters), read the audit log on each Auth Service host:

```xml
<localfile><location>/var/lib/teleport/log/*.log</location><log_format>json</log_format></localfile>
```

For Teleport Cloud or other audit backends, run the Teleport Event Handler plugin and have it write JSON lines to a file the agent reads.

**AD FS.** On each AD FS server, switch on AD FS auditing and collect the admin channel:

```
auditpol.exe /set /subcategory:"Application Generated" /failure:enable /success:enable
Set-AdfsProperties -AuditLevel Verbose
```

Then grant the AD FS service account the **Generate security audits** right (it has it by default on supported versions) and add to the agent configuration:

```xml
<localfile><location>AD FS/Admin</location><log_format>eventchannel</log_format></localfile>
```

The Security log is collected by default. On AD FS 2012 R2, use `Set-AdfsProperties -LogLevel` with `SuccessAudits,FailureAudits` instead of `-AuditLevel`.

**Jamf Pro.** On a self-hosted Jamf Pro server, read the access and change management logs from the Tomcat log directory. Change management records put the object's ID and name on the indented lines that follow, so read that file as multi-line:

```xml
<localfile><location>/usr/local/jss/logs/JSSAccess.log</location><log_format>syslog</log_format></localfile>
<localfile>
  <location>/usr/local/jss/logs/JAMFChangeManagement.log</location>
  <log_format>multi-line-regex</log_format>
  <multiline_regex match="start" replace="wspace">^(?:\[CHANGEMANAGEMENT\] )?\d{4}-\d\d-\d\d</multiline_regex>
</localfile>
```

Turn on change management logging under **Settings → System → Change Management**; its syslog option sends the same records to a syslog server. For Jamf Cloud, send the access and change management streams through log streaming to a destination that delivers the message text (the part starting `[JSSACCESSLOG]` or `[CHANGEMANAGEMENT]`) to the Wazuh manager or a relay; the decoders read that text with or without a syslog header.

**Jamf Protect.** In the Jamf Protect action configuration used by the client's plans, turn on the log file output, so that each Mac writes alerts to `/var/log/JamfProtect.log`, and read it with the Wazuh agent on the Mac:

```xml
<localfile><location>/var/log/JamfProtect.log</location><log_format>json</log_format></localfile>
```

Alternatively, send alerts with Protect's syslog output to a relay that writes the JSON body to a file.

**PRTG Network Monitor.** Create a notification template (**Setup → Account Settings → Notification Templates**) with **Send Syslog Message** pointed at the Wazuh manager or a relay, and set its message to exactly:

```
PRTGALERT status="%status" laststatus="%laststatus" device="%device" sensor="%name" group="%group" probe="%probe" host="%host" lastvalue="%lastvalue" message="%message" down="%down"
```

Attach it to the root group's notification triggers for **Down**, **Warning**, **Unusual** and the state returning to **Up**, so that every sensor inherits it.

**Infoblox NIOS.** Under **Grid → Grid Manager → Members → Grid Properties → Monitoring**, turn on external syslog to the Wazuh manager or a relay over TCP, with the categories for audit, RPZ (and **Log RPZ hits in CEF format** where offered) and Threat Protection, and turn on **Copy audit log messages to syslog**. Turn on RPZ logging on each response policy zone. DNS query logging is not needed for these rules and is very busy.

**Zoom.** Create a Server-to-Server OAuth app in the Zoom App Marketplace with only the report scopes named in `tools/collectors/zoom_reports.py`, and run that collector on a Linux host with the Wazuh agent, using the wodle and `localfile` settings in its header. Zoom's reports are produced in batches, so a five-minute interval is enough.

**Dropbox.** Create a scoped app in the Dropbox App Console with **Team** access and only the `events.read` scope, authorise it once as a team administrator with offline access to obtain a refresh token, and run `tools/collectors/dropbox_team_events.py` the same way. The app key, secret and refresh token go in their own file, mode 0600.

**Keeper Security.** In the Keeper Admin Console, under **Reporting & Alerts → External Logging**, add a **Syslog** push to the Wazuh manager or a relay on TCP port 6514 with TLS. Keeper refuses self-signed certificates, so the listener needs a certificate from a public CA, and Keeper's sending addresses must be allowed through the firewall. The rules read the RFC 5424 lines Keeper sends without changes.

**Slack.** The Audit Logs API exists only on Enterprise Grid. Create a Slack app with only the `auditlogs:read` user scope, have an Org Owner install it on the organisation, and run `tools/collectors/slack_audit_logs.py` with the resulting user token, using the wodle and `localfile` settings in its header.

**Salesforce.** Create a connected app with **Enable Client Credentials Flow** and the `api` scope, and set its run-as user to an integration user whose profile or permission set grants only **API Enabled** and **View Setup and Configuration**. Run `tools/collectors/salesforce_audit.py` against the org's My Domain URL. The collector reads `LoginHistory` and `SetupAuditTrail`, which exist in every edition with API access, so Shield Event Monitoring is not needed.

**Box.** Create a Platform app in the Box Developer Console with **Server Authentication (Client Credentials Grant)**, **App Access Only** and only the **Manage enterprise properties** scope, have a Box admin authorise it, and run `tools/collectors/box_admin_events.py` with the enterprise ID.

**Bitwarden.** Use the organisation API key from **Admin Console → Settings → Organization info** and run `tools/collectors/bitwarden_events.py`, with `region=eu` for the EU cloud or `region=self` and `base_url` for a self-hosted server. Events need a Teams or Enterprise organisation.

**LastPass.** Take the account number and provisioning hash from **Admin Console → Advanced → Enterprise API** and run `tools/collectors/lastpass_events.py`, with `region=eu` for lastpass.eu. The provisioning hash grants full Enterprise API access, so keep its file readable only by the collector's account and regenerate the hash if the collector host is rebuilt.

**Traefik.** Turn on the access log in JSON (`accessLog.format: json`, written to a file) and keep the `User-Agent` request header, which Traefik drops by default (`accessLog.fields.headers.names.User-Agent: keep`). Have the agent read the file as `json`. Keep the log on local disk owned by the Traefik service account, and rotate it.

**Caddy.** Add a `log` directive with `format json` and a file output to each site block and have the agent read the file as `json`. Caddy 2.7 and later give `request.client_ip`; set `trusted_proxies` where Caddy sits behind a load balancer so that it is the real client.

**Akamai.** Turn on SIEM integration for each security configuration in Control Center, then create an API client with **READ-ONLY** access to the SIEM API only and run `tools/collectors/akamai_siem.py` with the configuration IDs and an `.edgerc`-style credentials file readable only by the collector's account.

**Rspamd.** Have the agent read Rspamd's log file (`/var/log/rspamd/rspamd.log` on most systems) as `syslog`, or send Rspamd's log to syslog. Authenticated users appear in results only where the MTA passes them to Rspamd (Postfix's milter does).

**SpamAssassin.** spamd logs to syslog under the program name `spamd`, which the agent already reads from the mail log. Nothing else is needed.

**CrowdSec.** Add a file notification plugin that writes each alert as one line of JSON (`format: '{{range . -}}{{ . | toJson }}{{ "\n" }}{{ end -}}'`), point a profile at it, and have the agent read that file as `json`. Running the plugin on each machine is enough; the cross-machine rule needs all of them sending to the same manager.

**Fail2ban.** Have the agent read `/var/log/fail2ban.log` as `syslog`, or leave Fail2ban logging to the journal and collect it there.
**Microsoft IIS and ASP.NET.** Have the agent on each IIS server read the W3C logs as `iis` (`C:\inetpub\logs\LogFiles\W3SVC*\u_ex%y%m%d.log`), with at least the client address, method, URI stem, URI query and status fields switched on in IIS. Sysmon gives the process, file, network and DNS rules. Without Sysmon, switch on "Audit Process Creation" for the 4688 rules, and "Include command line in process creation events" for the command-line rule. The scheduled-task rule needs "Audit Other Object Access Events" (event 4698). The ViewState rules need the Application event log, which the agent collects by default. Adding the web roots to file integrity monitoring gives the file rule on servers without Sysmon.

## Confidence and Limits

Some formats are taken from documentation alone, so these rules should be checked against a client's live events when the collection is first switched on.

- **iLO:** HPE does not publish its event log messages as a list, so the rules match the phrases HPE's documentation and support cases show.
- **Nutanix:** Nutanix does not publish its audit identifiers, so the rules key on the operation type and the default message.
- **Splashtop and LogMeIn:** the event IDs come from forensic write-ups rather than vendor references.
- **TeamViewer:** some versions write `Connections_incoming.txt` in UTF-16. If those lines arrive garbled, the TeamViewer rules will not fire.

- **SentinelOne:** SentinelOne does not publish its list of activity types. The numbers used come from the management API's own list of types; newer consoles add types, so the most important detections (active threats, failed mitigations, agents uninstalled or disabled, anti-tamper, passphrases, exclusions, failed sign-ins, Remote Shell) also match the activity description. The CEF2 key names for the endpoint, user and file vary between console versions, so a rule may show those details empty; the activity description always names them.
- **Zscaler:** the feed formats are UK Cyber Defence's, built from Zscaler's NSS variables; the rules depend on the keys in them. Admin audit category names are matched by keyword (ADMIN, ROLE, API, AUTHENTICATION and so on), because Zscaler does not publish the full list. Zscaler Private Access (ZPA) is not covered.
- **Tomcat:** the server-log rules assume Tomcat's default `OneLineFormatter`. A deployment made through the Manager appears in the server log under an HTTP thread name (`http-nio-8080-exec-…`); a custom executor name would bypass rule 232205, but the access-log rule 232222 still applies.

- **Carbon Black Cloud:** the Data Forwarder's schema is different and is not covered; use `cbc-syslog`. Audit records have no type field, so the audit rules match the wording of `description`, which Carbon Black does not publish as a list. Check the first week of audit records against the rules and add phrases in the private repository if a console action is missed.
- **Cortex XDR:** the management audit sub-types are matched by keyword (exclusion, isolation, API key and so on), because Palo Alto Networks does not publish the full list. Cortex XDR's alert severity 0 (unknown) is kept at level 5 rather than ignored.
- **Malwarebytes:** the category and action names come from Malwarebytes' CEF documentation; older OneView consoles may use slightly different wording.
- **Kaspersky Security Center:** only the event types listed in the file have their own rules; everything else is kept at level 3 with KSC's own event name, so new types are visible. In CEF the host comes from `dhost` and the user from `duser`; object and threat names are only available in the Syslog format.
- **CEF without a syslog program name:** `decoders/cef_raw_decoders.xml` makes these lines decode for every vendor, so header-less CEF from products without their own rules now raises the generic rules 101348, 101346 and 101347 by the vendor's severity.

- **Netskope:** the admin audit log has no type field, so the audit rules match the wording of `audit_log_event`, which Netskope does not publish as a list. Check the first week of audit records.
- **OneLogin:** the event type IDs come from OneLogin's Event Resource documentation. Compare them with `GET /api/1/events/types` for the client's account before relying on the administration rules.
- **JumpCloud:** apart from the sign-in events, the event type names are matched by pattern (`admin_*`, `*_delete`, API keys, identity providers), because JumpCloud adds types without notice.
- **Keycloak:** the rules depend on the event logging settings above; without them only failed sign-ins arrive.
- **authentik:** events come from the API, so there is a delay of up to the collector's interval. The MFA device and flow rules key on authentik's model names, which can change between releases.
- **CyberArk:** the rules assume the Vault's ArcSight translator. Another translator changes the field layout. Failed Vault sign-ins by defined users are written to the Vault's own log, not the audit records, so only sign-ins by undefined users are covered.
- **Teleport:** role events (`role.created`, `role.updated`, `role.deleted`) did not appear in the reference samples, so they are matched by Teleport's documented event names only.
- **AD FS:** the user and address are inside an XML blob that Wazuh does not split into fields, so failures are counted across the farm rather than per user. Token-signing certificate theft (Golden SAML) needs domain controller auditing of the DKM container and is not covered here.
- **Group-based correlations on Windows events:** in testing, a frequency rule using `if_matched_group` counted each Windows event twice and fired at half its threshold. The AD FS rule and the RealVNC rule (now 231028 for Windows and 231029 for Linux) count with `if_matched_sid` instead.

- **Jamf Pro:** the change management object names (Script, Policy, API Integration and so on) follow Jamf's console wording, which can change between releases; check a week of records. Jamf Cloud's log streams need a destination that delivers the message text, because the JSON wrapper is decoded by Wazuh's JSON decoder first.
- **Jamf Protect:** an alert's analytic names are in an array that Wazuh keeps as JSON text, so the descriptions show the alert's tags; the full detail is in the alert record.
- **PRTG:** the rules depend on the message template above. PRTG's own sign-in failures are not sent through notifications and are not covered.
- **Infoblox:** RPZ hits are decoded only when they come through the Infoblox decoders, which load ahead of Wazuh's stock named decoder; a site that has excluded or renamed the stock decoders should check them. NIOS audit wording ("Modified AdminGroup" and so on) is matched by pattern.
- **Zoom:** Zoom's reports do not record failed sign-ins, so password guessing against Zoom accounts appears only in the identity provider's logs where Zoom uses single sign-on. Operation log details are free text and are matched by pattern.
- **Dropbox:** the collector adds flat copies of Dropbox's nested event fields (dbx_event and so on); the original record is kept unchanged alongside them.
- **Keeper:** the event names come from Keeper's ARAM event reference; Keeper adds events regularly, and anything without its own rule is kept at level 3.

- **Slack:** only Enterprise Grid has the Audit Logs API; other Slack plans have no equivalent feed. Slack adds audit actions regularly, and new ones are kept at level 3.
- **Salesforce:** `LoginHistory` and `SetupAuditTrail` are polled every few minutes, so alerts lag by up to the collector's interval. The administrative-permission rule matches the wording of `Display`, which Salesforce does not publish as a list. Wazuh reserves the names `Status` and `Action`, so the collector adds copies called `sf_status` and `sf_action` for the rules.
- **Box:** Box names an administrator signing in as another user `ADMIN_LOGIN`; the rules treat it that way. Routine file activity (previews, uploads, edits) is decoded but not alerted.
- **Bitwarden:** events carry user IDs, not names, so the collector looks up e-mail addresses from the member list on each run; a member removed before the run shows no address.
- **LastPass:** LastPass reports times in US Eastern time; the collector adds `TimeUTC`. Its action names are free text and not published as a list, so the rules match phrases, and LastPass changes its wording from time to time. The collector also adds `lp_action`, a copy of `Action`, because Wazuh reserves that name.
- **Traefik and Caddy:** the attack patterns are matched in the request path only, not in bodies or headers, and a 2xx answer does not prove an attack worked. Caddy's `status` key is a name Wazuh reserves, so the Caddy rules match the status code in the raw line.
- **Akamai:** rule tags (`ASE/WEB_ATTACK/...`, `AKAMAI/BOT/...`) and applied actions are matched by pattern; Akamai's policies can be renamed, so check the tags in a client's own events. Akamai keeps SIEM data for twelve hours, so a collector stopped for longer loses events and starts again from the last hour.
- **Rspamd and SpamAssassin:** symbol and test names are matched by pattern and depend on the modules each site runs. SpamAssassin result lines are first claimed by Wazuh's stock rule 3501, so the two result rules hang from it.
- **CrowdSec:** scenario names are matched by pattern (`cve`, `exploit`, `sqli`, `-bf`, `probing` and so on); scenarios from other publishers that do not follow these names fall to the level-4 rule.
- **Fail2ban:** in the log file, Wazuh's pre-decoder reads the component (`fail2ban.actions` and so on) as a host name, so `fail2ban.component` is filled only for syslog and journal lines.
- **Microsoft IIS and ASP.NET:** the request shapes and names come from incident reports, not from our own captures, and attackers change them; the addresses and domains date from December 2026. Behind a reverse proxy the IIS log shows the proxy's address unless `X-Forwarded-For` is logged. A cookieless session token and a long path are each legitimate on their own, so they alert only together. Rule 235332 alerts when the IIS worker writes a page, script or program outside ASP.NET's compilation folder, which an application that accepts such uploads will also do. No request details have been published for CVE-2026-105519, so it has no rule.

Arcserve, iBoss and Kemp LoadMaster were in scope but have no rules. Arcserve does not document its Windows event IDs publicly in a form that can be checked. iBoss sends CEF, which the generic CEF rules (101345 to 101348) already raise by the vendor's severity. Kemp does not publish the format of its WAF and system log lines, and none could be checked against real samples.

## Testing

**Microsoft IIS and ASP.NET (added on 2026-12-23).** `wazuh-analysisd -t` passes with no warnings, `tools/check-duplicates.py` finds no duplicates and `tools/lint-rules.py` reports no new findings. Twenty-six IIS log lines went through the manager's logtest and are kept in `tests/iis-aspnet-samples.jsonl`, which the manager test replays on every change; they include requests that must raise nothing, such as a cookieless session token on its own and curly quotation marks in a search query. Fifty Windows events were sent through the manager's event queue with the fields a real Sysmon or Security event carries, including `OriginalFileName`: each rule fired on its own event, and ordinary events (the worker compiling a page or writing a log file, a real Edge update task, a look-alike address or domain) did not raise them. Ten ViewState failures in a row raised the burst rule, and an exploitation request followed by a child process of the worker raised the level 15 rule. The earlier suites (1,537 events) and the 89-event regression set give the same results as before, and of 3,113 events built from existing rules only one changed result, as intended (see `FAULT_FIXES.md`).

**Traefik, Caddy, Akamai, Rspamd, SpamAssassin, CrowdSec and Fail2ban (added later on 2026-12-05).** `wazuh-analysisd -t` passes with no warnings, `tools/check-duplicates.py` finds no duplicates and `tools/lint-rules.py` reports no new findings. Three hundred and five sample events reached the expected rule through `wazuh-logtest`. They cover every rule in the seven files, both the log-file and syslog forms of Rspamd and Fail2ban, and count each correlation to its exact threshold. The Akamai collector was run against a mock API: its EdgeGrid signature matched one computed separately, it decoded Akamai's base64 rule lists, kept its offset between runs, started again from the last hour when the offset had expired, and refused a host outside luna.akamaiapis.net, a credentials file readable by others and a redirect. The earlier suites still pass, and the 89-event regression set gives identical results.

**Slack, Salesforce, Box, Bitwarden and LastPass (added later on 2026-12-05).** `wazuh-analysisd -t` passes with no warnings and `tools/check-duplicates.py` finds no duplicates. Six hundred and two sample events reached the expected rule through `wazuh-logtest`, covering every rule in the five files and counting each correlation to its exact threshold, including the bulk download, deletion and secret-access rules. The five collectors were run against mock APIs across successive runs. Each wrote every record once. The Box collector carried its stream position between runs, Bitwarden events gained member e-mail addresses, and LastPass times converted correctly from US Eastern time. The Salesforce collector refused a My Domain outside salesforce.com, and every collector refused a redirect. The earlier suites (335 and 225 events) still pass, and the 89-event regression set gives identical results.

The same work checked the older correlations that count events by group (`if_matched_group`). On Windows events these fire early: in a controlled test, a threshold of six fired on the fourth event and fifteen on the eighth. Of the existing Windows correlations, only the RevStealer rule 136316, written as three behaviours within three minutes, is materially affected; it fires on the second. The Sysmon, Lynx and CHOSEN BRICK correlations have a threshold of two and behave as written. Rule 136316 is left as it is, because firing a little early on a level 15 infection signal does no harm, and this note records why.

**Jamf, PRTG, Infoblox, Zoom, Dropbox and Keeper (added later on 2026-12-05).** `wazuh-analysisd -t` passes with no warnings and `tools/check-duplicates.py` finds no duplicates, including against Wazuh's own rule IDs. Three hundred and thirty-five sample events reached the expected rule through `wazuh-logtest`. They cover every rule in the six files and count each correlation to its threshold, and they include Jamf Pro lines with and without a syslog header, PRTG notifications with and without a program name, Infoblox lines with the normal header and with the extra IP address some members add, and Keeper's RFC 5424 lines. The two new collectors were run against mock APIs: each wrote every record once across successive runs, the Dropbox collector restarted cleanly from an expired cursor, and both refused a configuration file readable by others and a redirect. The earlier suites (225, 70 and 95 events) still pass. Eighty-nine events from existing sources, including Apache, BIND, DHCP and Gophish lines, gave identical results apart from one intended change described below.

Testing also showed that Wazuh does not decode XML entities such as `&amp;` and `&lt;` in rule and decoder files, so they were matched as literal text. Seven rules were affected and now use `\x26` and `\x3c` in their patterns, or a plain `&`: the Gophish rules 230320 and 230321, which missed simulation reports and form submissions whose `rid` parameter was not the first in the URL; the Data Loss Prevention rules 117642, 117649 and 117714, which never matched input redirected with `<`, and the AWS CloudWatch rule 100044, which never matched `<script`; and the Veeam root rule's description. The Gophish change is the one difference in the regression run.

**Netskope, OneLogin, JumpCloud, Keycloak, authentik, CyberArk, Teleport and AD FS (added later on 2026-12-05).** `wazuh-analysisd -t` passes with no warnings and `tools/check-duplicates.py` finds no duplicates, including against Wazuh's own rule IDs. Two hundred and twenty-five sample events reached the expected rule through `wazuh-logtest`, covering every rule in the seven non-Windows files and each correlation counted to its threshold. Those samples include Keycloak lines in both the quoted and the older unquoted format, a Keycloak line through syslog, and CyberArk Vault and PTA lines with and without a syslog header. Twenty-seven AD FS events injected into the analysis queue reached the expected rule, and the spraying rule fired on the fifteenth failure. The four new collectors were run against mock APIs: each wrote every event once across successive runs, refused a configuration file readable by others, and refused a redirect. The Okta collector now refuses redirects too, because Python's `urllib` would otherwise carry the token to the redirected host. Seventy-five events from existing sources, including Meraki, Suricata and other vendors' CEF and JSON, gave identical results apart from one intended change: two Meraki decoders grouped their alternatives badly and took any line without a program name containing words such as "flows". They now require the Meraki header, and real Meraki lines still decode as before.

**Carbon Black Cloud, Cortex XDR, Malwarebytes and Kaspersky Security Center (added later on 2026-12-05).** `wazuh-analysisd -t` passes with no warnings and `tools/check-duplicates.py` finds no duplicates, including against Wazuh's own rule IDs. Seventy sample events reached the expected rule: Carbon Black alert and audit JSON for every rule, including a failed sign-in series; Cortex XDR alerts and both audit logs, in RFC 5424 form and with a BSD syslog header; Malwarebytes detections with Nebula's timestamp prefix; Kaspersky events in the Syslog format, including two samples published with the MIT-licensed V1p3rL0rd KSC integration whose display names are in Russian, and in CEF with and without a syslog header; the frequency rules; and header-less CEF from another vendor. Sixty-two events from existing log sources, including SentinelOne, Maltrail, GravityZone and another vendor's CEF with a syslog header, gave identical results on `main` and on the branch, apart from the intended change: an RFC 5424 CEF line from another vendor, which no decoder read on `main`, now raises 101347 at level 10.

**SentinelOne, Zscaler and Tomcat (added later on 2026-12-05).** `wazuh-analysisd -t` passes with no warnings and `tools/check-duplicates.py` finds no duplicates, including against Wazuh's own rule IDs. Ninety-five sample events reached the expected rule: SentinelOne in CEF and CEF2, each with and without a syslog header, for every rule; the three Zscaler feeds for every rule; and Tomcat server-log and access-log lines, including a Manager password-guessing series, a WAR upload, PUT uploads of a JSP page and a session file, an ordinary JSP request that stays at Wazuh's level-0 web rule, and an AJP connector bound to the loopback address that is not reported. Fifty-seven events from existing log sources, including Apache access lines, another vendor's CEF, GravityZone and JSON from other products, gave identical results on `main` and on the branch.

**Products added first.**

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
