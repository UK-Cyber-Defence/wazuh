# Rules for UK Cyber Defence's Own Estate

These rules and decoders cover services in UK Cyber Defence's own estate that the ruleset did not cover before 2026-12-05: the HAProxy load balancers and keepalived on the gateway pair, the Tuwunel Matrix homeserver, Gophish, Nagios, the OpenSearch audit log of the Graylog Data Node, and the Graylog server. None of these products has rules in the stock Wazuh ruleset.

The rules are our own work, under the repository's MIT licence. No rules for these products were found in the community repositories reviewed in [`COMMUNITY_RULES.md`](COMMUNITY_RULES.md). Each log format was taken from the product's own source code, not from guesswork: the decoder headers name the source files used, and every rule was tested against lines built from those messages.

They use IDs 230000 to 230699, 100 per product. IDs from 230700 to 230999 are free for further rules about our own estate; 231000 onwards hold the client application rules (see `CLIENT_APPLICATIONS.md`).

## What Each File Covers

| Product | Rules | Decoder | Main detections |
|---|---|---|---|
| HAProxy | `rules/230000-haproxy.xml` | `decoders/haproxy_decoders.xml` | Backend server down (8) or back up (3); a backend with no server left (12); failed health checks; blocked requests, with a burst rule (10); resource exhaustion and internal errors; server-error bursts per backend (9); client-error scanning per source (10); bursts of TLS handshake failures (7). Since 2026-12-23: attack patterns in the request line (SQL injection, path traversal, Log4Shell, script and command injection, requests for sensitive files) answered with 2xx or 3xx (10) or refused (6), ten such requests from one address in two minutes (10), and requests shaped like the December 2026 IIS attacks NemesIIS and iis2bleed (12). |
| keepalived | `rules/230100-keepalived.xml` | `decoders/keepalived_decoders.xml` | Node became MASTER (7), BACKUP (5) or FAULT (10); flapping, meaning three MASTER transitions in ten minutes (12); failed check scripts (7); VRRP adverts with the wrong password or from a host that is not a peer (10); a second master advertising, which suggests split brain (8). |
| Matrix (Tuwunel) | `rules/230200-matrix.xml` | `decoders/tuwunel_decoders.xml` | Sign-ins (3); new account registered (8); password changes and deactivations; sign-in rate-limit table full (8); server errors and panics (12). Failed sign-ins come from the HAProxy or web proxy access log, with a password-guessing rule (10). |
| Gophish | `rules/230300-gophish.xml` | `decoders/gophish_decoders.xml` | Failed admin sign-ins (5), with a password-guessing rule (10); refused API keys, with a guessing rule (10); campaign launched (6); users created, changed or deleted, and API key reset (7); the initial admin password written to the log (7). Simulation results are also logged at level 3: form submissions and reported e-mails. |
| Nagios Core 4 | `rules/230400-nagios.xml` | `decoders/nagios_decoders.xml` | HARD host DOWN (9) and UNREACHABLE (7); five different hosts down within five minutes (12); HARD service CRITICAL (7), UNKNOWN and WARNING; ten services critical within five minutes (10); flapping; external commands that switch off checks, notifications or event handlers (8); Nagios shutting down (7). |
| OpenSearch audit log | `rules/230500-opensearch_audit.xml` | Wazuh's JSON decoder | Failed sign-ins (5), with a password-guessing rule (10); missing privileges, with a discovery rule (10); spoofed internal headers (8); access to the security index (9); security configuration changed (10); cluster settings changed (8); API tokens; index deletion (8), with a mass-deletion rule (12). |
| Graylog server | `rules/230600-graylog.xml` | `decoders/graylog_decoders.xml` | Failed web sign-ins (5), with a rule for repeated failures (10); authentication service unavailable (7); journal filling up (8); OpenSearch unhealthy (7). |

Rules below level 3 are not written to the alerts log. They exist so that the frequency rules can count them; the HAProxy 4xx and connection-error rules are examples.

## What Each Host Needs

The Wazuh agent on each host has to read the right log. The settings below belong in the agent's `ossec.conf`, or in the shared `agent.conf` of the host's agent group.

**HAProxy (gtw1, gtw2).** Set `log /dev/log local0` in the `global` section and `log global` in `defaults`. The traffic rules also need `option httplog` or `option tcplog` on each proxy, and the health-check rule needs `option log-health-checks`. On Ubuntu, rsyslog writes HAProxy's messages to `/var/log/haproxy.log`:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/haproxy.log</location>
</localfile>
```

**keepalived (gtw1, gtw2).** keepalived logs to the journal as `Keepalived_vrrp` or `Keepalived`, and rsyslog copies these messages to `/var/log/syslog`. The agent reads that file by default, so nothing needs adding.

**Tuwunel (iteron) and Gophish.** Both run under systemd, and their messages are in the journal under the identifiers `tuwunel` and `gophish`:

```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
  <filter field="SYSLOG_IDENTIFIER">^(tuwunel|gophish)$</filter>
</localfile>
```

Under systemd, Tuwunel writes straight to the journal by default, without colour codes, and the journal message holds only the text. Failed Matrix sign-ins appear only in the access log of the proxy in front of Tuwunel: HAProxy needs `option httplog` on the frontend that serves comms.cyber-defence.io, and Apache or nginx needs its access log read with `log_format` `apache` or `syslog`. If the Gophish admin server sits behind a proxy, it logs the proxy's address rather than the client's. In that case the password-guessing rule counts every failure together.

**Nagios.** Nagios writes to syslog by default (`use_syslog=1`), as `nagios` or, with the Ubuntu package, `nagios4`, so the agent's default `/var/log/syslog` reading covers it. If `use_syslog` is off, read `nagios.log` instead (the rules accept both forms):

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nagios4/nagios.log</location>
</localfile>
```

**OpenSearch audit log (Graylog Data Node).** Auditing has to be switched on and written as one JSON object per line to its own file. Set `plugins.security.audit.type: log4j` and `plugins.security.audit.config.log4j.logger_name: audit` in the OpenSearch configuration. Then add a log4j2 appender for the `audit` logger with the pattern `%m%n`, writing to `/var/log/opensearch/audit.json`. Exclude the Data Node's own authenticated requests (`plugins.security.audit.config.disabled_rest_categories: AUTHENTICATED,GRANTED_PRIVILEGES` and the same for transport), or the file will grow very quickly:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/opensearch/audit.json</location>
</localfile>
```

Graylog's index retention deletes old indices through the Data Node, so expected deletions raise rule 230512 (level 8). Once the retention job's account is known, add a level-0 child rule to the private repository for that account.

**Graylog server.** Read `/var/log/graylog-server/server.log` with `log_format` `syslog`. Graylog does not log the source address of a failed sign-in, so the repeated-failure rule counts failures per server rather than per source.

## Not Covered

**Danfoss and other refrigeration protocols.** The Danfoss honeypot has been switched off, so no rules were written for it. Detecting attacks on refrigeration or other OT controllers in a client's estate depends on the network sensor in front of them; Suricata or Zeek with OT protocol rules is the usual route.

**nftables, OpenVPN, Postfix, Suricata and Apache or nginx.** The stock Wazuh ruleset already covers these. nftables drops are logged in the same form as iptables drops when a `log prefix` is set.

## Testing

The HAProxy attack rules added on 2026-12-23 were tested with 17 log lines through the manager's logtest: each new rule fired, ordinary requests raised nothing, and the availability, blocked-connection and error rules fired as before. The lines are kept in `tests/haproxy-samples.jsonl` and replayed by the manager test on every change.

`wazuh-analysisd -t` passes, and `tools/check-duplicates.py` finds no duplicates across both repositories.

A Wazuh 4.14 test manager received 80 sample lines, each built from the messages in the product's source code. Every product had at least one line for every rule, in both log forms where there are two: Nagios through syslog and through `nagios.log`, and Graylog lines with a `Z` timestamp and with an offset timestamp. Tuwunel was tested in both its journal form and its console form, and Matrix sign-ins through both HAProxy and Apache. All 80 lines reached the expected rule. The 16 frequency rules were each tested with a burst of matching events, and all of them fired. A further test confirmed that five Nagios alerts for the same host do not raise the five-hosts rule.

The same manager then received 25 lines from other sources on `main` and on this branch, and the results were identical on both. The sources were sshd, sudo, systemd, Postfix, OpenVPN, kernel firewall, Apache and nginx access, Suricata, Maltrail CEF and MISP. The set also included lines shaped like the new formats from other programs: ISO-timestamped Java logs, logrus lines from other services, `[epoch]` lines, `Server x/y is DOWN` from another program, and JSON with an `audit_category` field but no `audit_format_version`. None of these existing events changed.

Two behaviours of Wazuh 4.14 shaped the decoders. First, once the pre-decoder has found a program name, Wazuh only tries decoders with a matching `program_name`, so the Nagios syslog and `nagios.log` forms need separate parent decoders. Second, the pre-decoder takes the ISO 8601 timestamp at the start of Graylog lines, and with a `Z` timestamp the level and opening bracket too, so the Graylog decoder matches on the class name instead.
