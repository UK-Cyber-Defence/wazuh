# Wazuh Engineering Blog Coverage

**Reviewed:** 2026-12-01 (UTC)
**Scope:** every article in the [Wazuh engineering blog](https://wazuh.com/blog/category/engineering/) published between 2024-12-01 and 2026-11-30 (97 articles)

## Summary

63 articles contained rules that were missing from this ruleset. Their 465 missing rules have been added, one file per article, as `rules/<ID>-<topic>.xml`, with IDs from 130000 to 136799 (100 per article). The one Yeti rule is in `900000-cyber_defence_rules.xml` as 942008. 13 articles describe detections this ruleset already had. 21 articles contain no Wazuh rules: they cover integrations, dashboards, vulnerability detection or platform topics.

A blog rule was left out when this repository, the private client repository or the stock Wazuh 4.14 ruleset already detects the same thing:

- The Downloads-folder FIM rules and the active-response removal rules that many malware articles repeat (already in `900000-cyber_defence_rules.xml`: 999802, 999803, 999602, 999603).
- The YARA decoders and YARA result rules that many malware articles repeat. This ruleset already decodes YARA output with `decoders/yara_decoders.xml` (rules 200100 to 200103) and `decoders/local_decoder.xml` (rules 999900 to 999903). The blog's `yara_decoder` would have no effect because the existing decoder matches the same lines first.
- The per-article known-malware-hash rules. Their SHA-256 hashes (55 in total, from the Lynx, Sosano, InvisibleFerret, XWorm, Auto-color, Koske and REVSTEALER articles) have been added to `lists/malicious-ioc/malware-hashes`, which stock rule 99901 checks on every FIM file addition or change.
- The Sysmon for Linux base rules in the Koske, InvisibleFerret and Auto-color articles, which `114131-sysmon_for_linux_rules.xml` already provides.
- Article versions of detections this ruleset already maintains: Razr, Brain Cipher, Lynx, Medusa, InvisibleFerret and DOGE Big Balls, and the generic shadow-copy, recovery and boot-policy rules in the Cephalus and GreenBlood articles.
- The Tetragon article, because `700000-tetragon.xml` already monitors Tetragon through JSON ingestion.

## Load Order

Wazuh reads rule files in name order. When an event matches a rule, Wazuh tries that rule's children with the level-0 children first, then the others from the highest level down, and load order only decides between children of the same level (corrected on 2026-12-01: this section previously said that the first matching child in load order wins). The new files load after the `1xxxxx` files and before the `2xxxxx` to `9xxxxx` files, `local_rules.xml` and the private `client_rules.xml`. Every new rule was checked against every later-loading rule that shares its parent, in three ways, on a Wazuh 4.14.11 manager:

1. **Pairwise.** For each of the 1,280 pairs, test events were generated from each rule's conditions and checked against the other rule.
2. **Existing rules.** Events built from the conditions of the 147 later-loading rules that share a parent with a new rule were run through the manager.
3. **New rules.** Three events per new rule (651 in all) were run through the manager.

The second and third tests compare results with the earlier layout, in which the new files loaded last. After the changes below, all 780 events give the same result in both layouts.

Re-check on 2026-12-01. The rule loader used for these tests missed rules that follow a per-rule `<group>` tag, and the tests only covered rules that load after the blog files, although a higher-level blog rule can also take events from a rule in an earlier file. The check was repeated with the corrected tool against all 1,801 existing rules that share a parent with a blog rule, comparing the ruleset with and without the blog files. 1,711 of the 1,715 events that could be generated gave the same result. The other four are DLL files created outside the usual system and application folders, which stock rules 92217 and 92227 reported at level 6 and rule 136004 (Windows privilege escalation) now reports at level 10. See [`SOCFORTRESS_SYNC.md`](SOCFORTRESS_SYNC.md#testing).

- The new rules that repeated an existing detection were removed (listed above). Loaded earlier, they would have replaced the maintained version.
- The OpenCTI article's catch-all rule for every Sysmon DNS query (blog 100025) was not included. It would have turned every DNS query into an alert ahead of this ruleset's DNS rules.
- The FIM malware-hash checks (999050 and 999051 from the Hive indicators, 800037 for Lynx) are now in `100001-fim_malware_hash_checks.xml`, which loads before every path-based FIM rule. A file whose hash is on a malware list now raises the hash alert, even in a directory that a path rule also watches. This was already a problem before the blog rules: the Downloads and /home FIM rules (999800 to 999803) pre-empted the Hive hash checks.

## Changes to Article Code

1. **Zeek** (both Zeek articles). The articles add 47 child decoders to Wazuh's stock `json` decoder. Several match generic keys such as `"query"`, `"name"`, `"version"` and `"service"`, so they would add fields to Office 365, Azure, AWS and other JSON events and run on every JSON event. The Zeek rules use the native JSON keys (`query`, `answers`, `conn_state`, `validation_status`, `TTLs`, `AA`, `id.orig_h`, `id.resp_h`, `id.orig_p`, `id.resp_p`) instead, and the decoders are not installed. The Zeek base rule also requires a `zeek` log location and a `ts` field, so it does not claim every JSON event.
2. **Zeek DNS spoofing.** The low-TTL pattern was not anchored and matched any TTL. It now matches when the first TTL is below 60 seconds.
3. **Coraza WAF.** The repeated-detection rule counted any alert in the stock `web_attack` group. It now counts only the Coraza detections.
4. **Admin By Request.** The article's rule file has an unclosed `</mitre>` tag, which stops Wazuh loading it. The tag is closed.
5. **Allowlist rules are opt-in.** Rules that alert when something is *not* on an allowlist would alert on every event until the allowlist is filled in. Each now also requires the account, host or network to be enrolled, so nothing fires until it is:

| Rule | Alerts when | Enrolment list (seed) | Allowlist (seed) |
|---|---|---|---|
| 133301 | AWS console login from an IP not on the allowlist | `aws-allowlist-enforced-accounts` (AWS account IDs) | `trusted-ips` |
| 135700, 135702 (and correlations 135704, 135705) | AWS access key used, or IAM persistence, from an unrecognised IP | `aws-allowlist-enforced-accounts` | `trusted_aws_ips`, `aws_service_identities` |
| 136501 | Unapproved USB disk connected | `usb-controlled-hosts` (computer names) | `approved-transfer-media` |
| 134702, 134703 | DNS answer from a resolver not on the allowlist (Zeek) | `zeek-dns-monitored-networks` (client addresses) | `Allowed_dnsresolvers` |

6. **Zeek rules on a production sensor** (2026-12-05). With the [UK Cyber Defence Zeek node](https://github.com/UK-Cyber-Defence/wazuh-zeek-node) feeding the managers, the Zeek rules were reorganised and tested end to end on a Wazuh 4.14.11 manager with traffic replayed through the node:
   - Rules 132710 to 132732 send each Zeek event down its own branch by the log's file path, and the blog rules moved under the matching branch: 132701, 132702 and 132705 under DNS (132711), 132703 under connections (132710), 132706 and 132707 under TLS (132713). As level-0 children, the dispatch rules are tried before the blog rules, which would otherwise take events from every sensor rule below their level.
   - 132701 (every resolved DNS query, level 5), 132703 (every rejected connection, level 7), 132706 (every TLS connection to a self-signed server, level 8) and 132707 (every TLS connection to an expired certificate, level 12) are now level 2, which is below the alert threshold, so they are not stored. They stay as parents and counters: 134700 to 134703 still hang from 132701 and 132704 still counts 132703. Zeek's own notices, raised once per server or certificate per day, report the certificate findings (150058, 150059), and the node's scan detection reports scans (150051, 150052).
   - 132704 now counts rejected connections from one source (`same_field` on `id.orig_h`); the article counted rejections from all sources together, so unrelated refusals added up to a "port scan". It also carries MITRE T1046.
   - The new detections are in `rules/150000-zeek_sensor.xml`; see the README.
7. **HashiCorp Vault responses** (2026-12-05). Rules 134210 (successful response) and 134211 (failed response) tested `data.error`. Inside analysisd fields carry no `data.` prefix, which exists only in `alerts.json`, so 134211 never matched and the negated test in 134210 never matched either: every audit response stopped at 134208 (level 0). 134211 now tests `error`, the top-level key in Vault's audit record, and 134210 has no error test; Wazuh tries the level-7 sibling first, so a response with an error reaches 134211 and every other response 134210.

## Lists

`lists/revstealer-domains` and `lists/revstealer-polygon-rpc` are indicator lists from the REVSTEALER article and are managed by this repository.

The lists in `seed-lists/` hold values each environment maintains itself. `deploy.sh` installs a seed list only if the file does not exist on the manager, and never overwrites or removes it. Besides the enrolment lists and allowlists above, they are `protected-services` (136704, Linux impact) and the four phishing lists `phishing_urls`, `phishing_domains`, `phishing_ips` and `phishing_md5s` (134301 to 134304). The article fills the phishing lists from URLhaus, sebsauvage, NERD and MalwareBazaar. The seed copies contain placeholders or the article's examples.

## Articles

| Published | Article | File | Rules added | Notes |
|---|---|---|---:|---|
| 2026-11-19 | [Detecting common Linux impact techniques with Wazuh / Wazuh](https://wazuh.com/blog/detecting-common-linux-impact-techniques-with-wazuh/) | `rules/136700-linux_impact.xml` | 16 | — |
| 2026-11-12 | [Detecting APT repository tampering on Ubuntu with Wazuh / Wazuh](https://wazuh.com/blog/detecting-apt-repository-tampering-on-ubuntu-with-wazuh/) | `rules/136600-apt_repository_tampering.xml` | 7 | — |
| 2026-11-05 | [Detecting threats in an air-gapped environment with Wazuh / Wazuh](https://wazuh.com/blog/detecting-threats-in-an-air-gapped-environment-with-wazuh/) | `rules/136500-air_gapped.xml` | 5 | — |
| 2026-10-29 | [Detecting PHP2Shell remote code execution with Wazuh / Wazuh](https://wazuh.com/blog/detecting-php2shell-remote-code-execution-with-wazuh/) | `rules/136400-php2shell.xml` | 6 | — |
| 2026-10-15 | [Detecting and responding to REVSTEALER malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-revstealer-malware-with-wazuh/) | `rules/136300-revstealer.xml` | 21 | — |
| 2026-10-08 | [Detecting eBPF-based attacks on Linux endpoints with Wazuh / Wazuh](https://wazuh.com/blog/detecting-ebpf-based-attacks-on-linux-endpoints-with-wazuh/) | `rules/136200-ebpf_attacks.xml` | 7 | — |
| 2026-10-01 | [Monitoring Kyverno policy violations with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-kyverno-policy-violations-with-wazuh/) | `rules/136100-kyverno.xml` | 16 | — |
| 2026-09-24 | [Detecting common Windows privilege escalation techniques with Wazuh / Wazuh](https://wazuh.com/blog/detecting-common-windows-privilege-escalation-techniques-with-wazuh/) | `rules/136000-windows_privilege_escalation.xml` | 6 | — |
| 2026-09-17 | [Securing web applications with Coraza WAF and Wazuh / Wazuh](https://wazuh.com/blog/securing-web-applications-with-coraza-waf-and-wazuh/) | `rules/135900-coraza_waf.xml` | 9 | — |
| 2026-09-10 | [Detecting Windows attacks with Microsoft Defender ASR and Wazuh  / Wazuh](https://wazuh.com/blog/detecting-windows-attacks-with-microsoft-defender-asr-and-wazuh/) | `rules/135800-defender_asr.xml` | 7 | — |
| 2026-09-03 | [Detecting AWS access key compromise with Wazuh / Wazuh](https://wazuh.com/blog/detecting-aws-access-key-compromise-with-wazuh/) | `rules/135700-aws_access_key_compromise.xml` | 6 | — |
| 2026-08-20 | [Detecting Langflow CVE-2026-33017 exploitation with Wazuh / Wazuh](https://wazuh.com/blog/detecting-cve-2026-33017-exploitation-in-langflow-with-wazuh/) | `rules/135600-langflow_cve_2026_33017.xml` | 6 | — |
| 2026-08-13 | [Detecting unauthorized SUID and SGID binaries with Wazuh / Wazuh](https://wazuh.com/blog/detecting-unauthorized-suid-and-sgid-binaries-with-wazuh/) | `rules/135500-suid_sgid_binaries.xml` | 3 | — |
| 2026-08-06 | [Scanning Kubernetes infrastructure against CIS Benchmark with Wazuh / Wazuh](https://wazuh.com/blog/scanning-kubernetes-infrastructure-against-cis-benchmark-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2026-07-30 | [Automating security reporting and response with Wazuh and Shuffle / Wazuh](https://wazuh.com/blog/automating-security-reporting-and-response-with-wazuh-and-shuffle/) | — | 0 | No Wazuh rules in the article. |
| 2026-07-23 | [Monitoring end-of-life software with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-end-of-life-software-with-wazuh/) | `rules/135400-end_of_life_software.xml` | 4 | — |
| 2026-07-16 | [Detecting common Linux privilege escalation techniques with Wazuh / Wazuh](https://wazuh.com/blog/detecting-common-linux-privilege-escalation-techniques-with-wazuh/) | `rules/135300-linux_privilege_escalation.xml` | 17 | — |
| 2026-07-13 | [Real-time threat correlation with Wazuh and OpenCTI / Wazuh](https://wazuh.com/blog/real-time-threat-correlation-with-wazuh-and-opencti/) | `rules/135200-opencti_correlation.xml` | 5 | The article's catch-all rule for every Sysmon DNS query (blog 100025) is not included; see below. |
| 2026-07-02 | [Defending against the RoguePlanet vulnerability with Wazuh / Wazuh](https://wazuh.com/blog/defending-against-the-rogueplanet-vulnerability-with-wazuh/) | `rules/135100-rogueplanet.xml` | 11 | — |
| 2026-06-25 | [Detecting Stratus Red Team adversary emulation on Microsoft Azure with Wazuh / Wazuh](https://wazuh.com/blog/detecting-stratus-red-team-adversary-emulation-on-microsoft-azure-with-wazuh/) | `rules/135000-azure_stratus_red_team.xml` | 8 | — |
| 2026-06-18 | [Managing shadow IT with Wazuh / Wazuh](https://wazuh.com/blog/managing-shadow-it-with-wazuh/) | `rules/134900-shadow_it.xml` | 4 | — |
| 2026-06-04 | [Threat hunting with Agentic AI and Wazuh / Wazuh](https://wazuh.com/blog/threat-hunting-with-agentic-ai/) | — | 0 | No Wazuh rules in the article. |
| 2026-05-28 | [Monitoring MongoDB Atlas with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-mongodb-atlas-with-wazuh/) | `rules/134800-mongodb_atlas.xml` | 11 | — |
| 2026-05-14 | [Enforcing secure forensic archive with Wazuh and Shuffle / Wazuh](https://wazuh.com/blog/enforcing-secure-forensic-archive-with-wazuh-and-shuffle/) | — | 0 | No Wazuh rules in the article. |
| 2026-05-07 | [Detecting DNS spoofing attacks with Wazuh / Wazuh](https://wazuh.com/blog/detecting-dns-spoofing-attacks-with-wazuh/) | `rules/134700-zeek_dns_spoofing.xml` | 5 | — |
| 2026-05-06 | [Wazuh integration with Shuffle / Wazuh](https://wazuh.com/blog/wazuh-integration-with-shuffle/) | — | 0 | Already covered. every rule is already present |
| 2026-04-30 | [Detecting Kubernetes attacks with Wazuh / Wazuh](https://wazuh.com/blog/detecting-kubernetes-attacks-with-wazuh-2/) | `rules/134600-kubernetes_attacks.xml` | 16 | — |
| 2026-04-23 | [Detecting Kubernetes misconfigurations with KubeLinter and Wazuh / Wazuh](https://wazuh.com/blog/detecting-kubernetes-with-kubelinter-and-wazuh/) | `rules/134500-kubelinter.xml` | 9 | — |
| 2026-04-16 | [Detecting and responding to BQTLock ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-bqtlock-ransomware-with-wazuh/) | `rules/134400-bqtlock_ransomware.xml` | 9 | — |
| 2026-04-09 | [Automating Linux endpoint hardening with Wazuh / Wazuh](https://wazuh.com/blog/automating-linux-endpoint-hardening-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2026-04-01 | [Detecting phishing attacks with Wazuh and Shuffle / Wazuh](https://wazuh.com/blog/detecting-phishing-attacks-with-wazuh-and-shuffle/) | `rules/134300-phishing_shuffle.xml` | 5 | — |
| 2026-03-26 | [Monitoring HashiCorp Vault activities with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-hashicorp-vault-activities-with-wazuh/) | `rules/134200-hashicorp_vault.xml` | 21 | — |
| 2026-03-19 | [Enriching Wazuh vulnerability detection with Google Gemini integration / Wazuh](https://wazuh.com/blog/enriching-wazuh-vulnerability-detection-with-google-gemini-integration/) | `rules/134100-gemini_vulnerability_enrichment.xml` | 4 | — |
| 2026-03-12 | [Detecting and responding to GreenBlood ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-greenblood-ransomware-with-wazuh/) | `rules/134000-greenblood_ransomware.xml` | 6 | The shadow-copy, recovery and boot-policy rules (blog 100203 to 100205) are not included; 910106 to 910109 already detect them. |
| 2026-03-05 | [Detecting DNS tunneling attacks with Wazuh / Wazuh](https://wazuh.com/blog/detecting-dns-tunneling-attacks-with-wazuh/) | `rules/133900-dns_tunneling_attacks.xml` | 8 | — |
| 2026-02-26 | [Detecting and responding to Salat stealer with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-salat-stealer-with-wazuh/) | `rules/133800-salat_stealer.xml` | 6 | — |
| 2026-02-23 | [Auditing Kubernetes with Wazuh / Wazuh](https://wazuh.com/blog/auditing-kubernetes-with-wazuh/) | `rules/133700-kubernetes_audit.xml` | 5 | — |
| 2026-02-19 | [Automating Windows endpoint hardening with Wazuh  / Wazuh](https://wazuh.com/blog/automating-windows-endpoint-hardening-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2026-02-09 | [Monitoring access control violations with Open Policy Agent (OPA) and Wazuh / Wazuh](https://wazuh.com/blog/monitoring-access-control-violations-with-open-policy-agent-opa-and-wazuh/) | `rules/133600-open_policy_agent.xml` | 11 | — |
| 2026-01-29 | [Incident management with Wazuh and Rootly / Wazuh](https://wazuh.com/blog/incident-management-with-wazuh-and-rootly/) | — | 0 | Already covered. The only rule is identical to stock rule 60122. |
| 2026-01-22 | [Detecting and responding to Rhadamanthys stealer with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-rhadamanthys-stealer-with-wazuh/) | `rules/133500-rhadamanthys_stealer.xml` | 10 | — |
| 2026-01-12 | [Open source software as the future of cybersecurity  / Wazuh](https://wazuh.com/blog/open-source-software-as-the-future-of-cybersecurity/) | — | 0 | No Wazuh rules in the article. |
| 2025-12-26 | [Detecting and responding to Cephalus ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-cephalus-ransomware-with-wazuh/) | `rules/133400-cephalus_ransomware.xml` | 4 | The shadow-copy deletion rule (blog 107014) is not included; 910105 already detects it. |
| 2025-12-18 | [Detecting React CVE-2025-55182 RCE vulnerability with Wazuh / Wazuh](https://wazuh.com/blog/detecting-react-cve-2025-55182-rce-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-12-11 | [Automated password rotation with Wazuh and Shuffle / Wazuh](https://wazuh.com/blog/automated-password-rotation-with-wazuh-and-shuffle/) | `rules/133300-aws_console_login_password_rotation.xml` | 2 | — |
| 2025-12-05 | [Detecting Next.js CVE-2025-66478 RCE vulnerability with Wazuh / Wazuh](https://wazuh.com/blog/detecting-next-js-cve-2025-66478-rce-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-11-26 | [Detecting Chrome CVE-2025-13223 vulnerability with Wazuh / Wazuh](https://wazuh.com/blog/detecting-chrome-cve-2025-13223-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-11-20 | [Detecting and responding to Funklocker ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-funklocker-ransomware-with-wazuh/) | `rules/133200-funklocker_ransomware.xml` | 10 | — |
| 2025-11-17 | [Monitoring Snowflake data warehouse with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-snowflake-data-warehouse-with-wazuh/) | `rules/133100-snowflake_data_warehouse.xml` | 7 | — |
| 2025-11-05 | [Improving IT hygiene using Wazuh  / Wazuh](https://wazuh.com/blog/improving-it-hygiene-using-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-10-22 | [Wazuh agent deployment strategies for persistence in Kubernetes / Wazuh](https://wazuh.com/blog/wazuh-agent-deployment-strategies-for-a-kubernetes-environment/) | — | 0 | No Wazuh rules in the article. |
| 2025-10-14 | [Detecting Maranhão Stealer with Wazuh / Wazuh](https://wazuh.com/blog/detecting-maranhao-stealer-with-wazuh/) | `rules/133000-maranhao_stealer.xml` | 7 | — |
| 2025-10-07 | [Detecting Gunra Ransomware with Wazuh Alerts / Wazuh](https://wazuh.com/blog/detecting-gunra-ransomware-with-wazuh/) | `rules/132900-gunra_ransomware.xml` | 5 | — |
| 2025-09-30 | [Security Observability on Linux with Wazuh and Tetragon Insights / Wazuh](https://wazuh.com/blog/security-observability-on-linux-with-wazuh-and-tetragon/) | — | 0 | Already covered. Tetragon is already monitored by 700000-tetragon.xml (JSON ingestion), which covers process execution, exit and kernel probe events. |
| 2025-09-23 | [Detecting Koske malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-koske-malware-with-wazuh/) | `rules/132800-koske.xml` | 6 | — |
| 2025-09-16 | [Network security monitoring with Wazuh and Zeek / Wazuh](https://wazuh.com/blog/network-security-monitoring-with-wazuh-and-zeek/) | `rules/132700-zeek.xml` | 8 | — |
| 2025-09-03 | [Integrating Admin By Request (ABR) with Wazuh / Wazuh](https://wazuh.com/blog/integrating-admin-by-request-abr-with-wazuh/) | `rules/132600-admin_by_request_abr.xml` | 6 | — |
| 2025-08-26 | [Detecting defense evasion techniques with Wazuh / Wazuh](https://wazuh.com/blog/detecting-defense-evasion-techniques-with-wazuh/) | `rules/132500-defense_evasion.xml` | 3 | — |
| 2025-08-19 | [Integrating ServiceNow with Wazuh / Wazuh](https://wazuh.com/blog/integrating-servicenow-with-wazuh/) | — | 0 | Already covered. The only rule is identical to stock rule 60122. |
| 2025-08-12 | [Measuring Wazuh performance and operational efficiency / Wazuh](https://wazuh.com/blog/measuring-wazuh-performance-and-operational-efficiency/) | — | 0 | No Wazuh rules in the article. |
| 2025-08-06 | [Detecting LodaRAT malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-lodarat-malware-with-wazuh/) | `rules/132400-lodarat.xml` | 2 | — |
| 2025-07-30 | [Monitoring MariaDB server with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-mariadb-server-with-wazuh/) | `rules/132300-mariadb_server.xml` | 15 | — |
| 2025-07-24 | [Integrating Dependency-Track with  Wazuh / Wazuh](https://wazuh.com/blog/integrating-dependency-track-with-wazuh/) | `rules/132200-dependency_track.xml` | 6 | — |
| 2025-07-17 | [Detecting Auto-color malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-auto-color-malware-with-wazuh/) | `rules/132100-auto_color.xml` | 5 | — |
| 2025-07-11 | [Wazuh ruleset as code (RaC) / Wazuh](https://wazuh.com/blog/wazuh-ruleset-as-code-rac/) | — | 0 | No Wazuh rules in the article. |
| 2025-07-03 | [Integrating ESET PROTECT Hub with Wazuh / Wazuh](https://wazuh.com/blog/integrating-eset-protect-hub-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-07-01 | [Detecting and responding Mamona ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-mamona-ransomware-with-wazuh/) | `rules/132000-mamona_ransomware.xml` | 2 | — |
| 2025-06-26 | [Detecting DOGE Big Balls ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-doge-big-balls-ransomware-with-wazuh/) | — | 0 | Already covered by `100020-doge_big_balls_ransomware_rules.xml`. |
| 2025-06-24 | [Wazuh for CMMC compliance / Wazuh](https://wazuh.com/blog/wazuh-for-cmmc-compliance/) | `rules/131800-cmmc.xml` | 1 | — |
| 2025-06-17 | [Detecting XWorm malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-xworm-malware-with-wazuh/) | — | 0 | Already covered. every rule is already present |
| 2025-06-13 | [Leveraging artificial intelligence for threat hunting in Wazuh / Wazuh](https://wazuh.com/blog/leveraging-artificial-intelligence-for-threat-hunting-in-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-06-11 | [Addressing the CVE-2025-24016 vulnerability / Wazuh](https://wazuh.com/blog/addressing-the-cve-2025-24016-vulnerability/) | — | 0 | No Wazuh rules in the article. |
| 2025-06-03 | [Monitoring Hyper-V with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-hyper-v-with-wazuh/) | `rules/131700-hyper_v.xml` | 9 | — |
| 2025-05-29 | [Enhancing Linux security with AppArmor and Wazuh / Wazuh](https://wazuh.com/blog/enhancing-linux-security-with-apparmor-and-wazuh/) | `rules/131600-apparmor.xml` | 3 | — |
| 2025-05-21 | [Detecting Chrome CVE-2025-4664 vulnerability with Wazuh / Wazuh](https://wazuh.com/blog/detecting-chrome-cve-2025-4664-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-05-15 | [Detecting FrigidStealer malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-frigidstealer-malware-with-wazuh/) | — | 0 | Already covered. All rules and decoders already present in 100025-frigidstealer_rules.xml and frigidstealer_decoders.xml. |
| 2025-05-09 | [Detecting and responding to InvisibleFerret with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-responding-to-invisibleferret-with-wazuh/) | — | 0 | Already covered by 999506 to 999510 in `900000-cyber_defence_rules.xml`. |
| 2025-04-30 | [Detecting Windows persistence techniques with Wazuh / Wazuh](https://wazuh.com/blog/detecting-windows-persistence-techniques-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-04-24 | [Detecting Medusa ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-medusa-ransomware-with-wazuh/) | — | 0 | Already covered by 910115 to 910120 in `900000-cyber_defence_rules.xml`. |
| 2025-04-16 | [Monitoring Rapid SCADA with Wazuh / Wazuh](https://wazuh.com/blog/monitoring-rapid-scada-with-wazuh/) | `rules/131300-rapid_scada.xml` | 16 | — |
| 2025-04-10 | [Detecting Impacket with Wazuh / Wazuh](https://wazuh.com/blog/detecting-impacket-with-wazuh/) | — | 0 | Already covered. Both rules already present in 110010-impacket.xml. |
| 2025-04-03 | [Detecting and removing Sosano backdoor malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-and-removing-sosano-backdoor-malware-with-wazuh/) | — | 0 | Already covered. every rule is already present |
| 2025-03-25 | [Cloud native security with Wazuh and Falco / Wazuh](https://wazuh.com/blog/cloud-native-security-with-wazuh-and-falco/) | `rules/131200-falco.xml` | 8 | — |
| 2025-03-13 | [Detecting data exfiltration using Living Off the Land tools with Wazuh / Wazuh](https://wazuh.com/blog/detecting-data-exfiltration-using-living-off-the-land-tools-with-wazuh/) | `rules/131100-lotl_data_exfiltration.xml` | 4 | — |
| 2025-03-06 | [Detecting Peaklight malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-peaklight-malware-with-wazuh/) | `rules/131000-peaklight.xml` | 5 | — |
| 2025-02-28 | [Container image security with Wazuh and Trivy / Wazuh](https://wazuh.com/blog/container-image-security-with-wazuh-and-trivy/) | `rules/130900-trivy_container_images.xml` | 6 | — |
| 2025-02-24 | [Detecting Lynx ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-lynx-ransomware-with-wazuh/) | `rules/130800-lynx_ransomware.xml` | 1 | Only the rollback rule is new; the detections are already covered by 800035 to 800040 in `800000-malware.xml`. |
| 2025-02-12 | [Integrating Wazuh with the Yeti platform / Wazuh](https://wazuh.com/blog/integrating-wazuh-with-yeti-platform/) | `rules/900000-cyber_defence_rules.xml` | 1 | The one new rule chains to 942001, so it is in `900000-cyber_defence_rules.xml` as 942008. |
| 2025-02-04 | [Detecting Brain Cipher ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-brain-cipher-ransomware-with-wazuh/) | — | 0 | Already covered by 800021 to 800028 in `800000-malware.xml`. |
| 2025-01-28 | [Detecting compromised accounts with HIBP and Wazuh / Wazuh](https://wazuh.com/blog/detecting-compromised-accounts-with-hibp-and-wazuh/) | `rules/130500-hibp.xml` | 1 | — |
| 2025-01-23 | [Enhancing threat intelligence with Wazuh and Criminal IP integration / Wazuh](https://wazuh.com/blog/enhancing-threat-intelligence-with-wazuh-and-criminal-ip-integration/) | `rules/130400-criminal_ip.xml` | 16 | — |
| 2025-01-15 | [Detecting Razr ransomware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-razr-ransomware-with-wazuh/) | — | 0 | Already covered by 111900 to 111902 in `900000-cyber_defence_rules.xml`. |
| 2025-01-07 | [Leveraging Claude Haiku in the Wazuh dashboard for LLM-powered insights / Wazuh](https://wazuh.com/blog/leveraging-claude-haiku-in-the-wazuh-dashboard-for-llm-powered-insights/) | — | 0 | No Wazuh rules in the article. |
| 2024-12-24 | [Integrating Wazuh with DefectDojo for DevSecOps / Wazuh](https://wazuh.com/blog/integrating-wazuh-with-defectdojo-for-devsecops/) | `rules/130200-defectdojo.xml` | 5 | — |
| 2024-12-18 | [Detecting DeerStealer malware with Wazuh / Wazuh](https://wazuh.com/blog/detecting-deerstealer-malware-with-wazuh/) | `rules/130100-deerstealer.xml` | 7 | — |
| 2024-12-11 | [BLX stealer detection and response using Wazuh / Wazuh](https://wazuh.com/blog/blx-stealer-detection-and-response-using-wazuh/) | `rules/130000-blx_stealer.xml` | 4 | — |
| 2024-12-05 | [How Wazuh provides endpoint security without kernel-level access / Wazuh](https://wazuh.com/blog/how-wazuh-provides-endpoint-security-without-kernel-level-access/) | — | 0 | No Wazuh rules in the article. |
