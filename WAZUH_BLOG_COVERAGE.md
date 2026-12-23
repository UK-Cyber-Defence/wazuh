# Wazuh Engineering Blog Coverage

**Reviewed:** 2026-12-01 and 2026-12-22 (UTC)
**Scope:** every article on the [Wazuh blog](https://wazuh.com/blog/) that contains Wazuh rules. The first review covered the 97 engineering articles published between 2024-12-01 and 2026-11-30. The second, [below](#review-of-2026-12-22), covered the other 127 articles with rules: those published from 2016 to November 2024, the three published in December 2026 up to the review date, and one rule-bearing article filed under news.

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

## Review of 2026-12-22

### How the Review Was Done

All 409 posts on the blog were downloaded through its WordPress API. 224 contain Wazuh rules; 97 had been reviewed on 2026-12-01, which left 127. Their rule, decoder and list blocks were extracted and compared with this ruleset, the private client rules and the stock Wazuh 4.14 ruleset, first by exact conditions and then by reading each article's rules against the existing detections. The exact comparison now also compares the attributes of CDB list lookups (`lookup`, `check_value`). Without that, three article rules that check different audit keys were taken for stock rule 80780 and mapped to it, which would have hung later rules from the wrong parent; the 2026-12-01 import has no rules of that kind and was not affected.

88 articles had rules this ruleset lacked. Their 450 rules are in `rules/<ID>-<topic>.xml`, one file per article, with IDs 136900 to 145799 (145200 to 145299 is unused, see the GravityZone entry below). 11 decoder files support them. 39 articles needed nothing: 6 were already covered rule for rule, and 33 were left out for the reasons in the table.

### What Was Left Out

- **Rules this ruleset already has in another form.** The SOCFortress MITRE technique files, the stock Sysmon rules (`0800-sysmon_id_1.xml` and the other `08xx`/`09xx` files), the ransomware behaviour rules 910105 to 910109 and 800201 to 800209, the Downloads and /home FIM rules 999800 to 999803, and the client-application files (AbuseIPDB, SentinelOne, MikroTik, GravityZone, Snake keylogger, BlackSuit) already detect what these articles detect. Each case is named in the table.
- **Obsolete rules.** Four articles from 2016 and 2017 were written for the Windows and Sysmon log formats Wazuh used before eventchannel decoding; their parent rules either no longer exist or never see current events.
- **Tutorial examples and demonstrations.** Rules that show how a feature works (e-mail alerts, writing a decoder, rsyslog, a scan script, an IoC-building script) and raise every event of a kind.
- **Operational monitoring.** CPU, memory, disk, container health and Windows performance counters. These belong in the monitoring platform, not in the security alert stream.
- **Known-hash rules.** As on 2026-12-01, the article hashes (28 in total, including the Pandora and WhisperGate rules) are in `lists/malicious-ioc/malware-hashes`, which stock rule 99901 checks.

### Changes to Article Code

Each change is also marked in the file it was made in.

1. **Regular expressions that could stall analysisd.** The Log4Shell rules (137400, 137401) chained five unbounded `\S*` and a nested repeat; in testing, the article's pattern ran for more than two minutes on one 400-character line. The Raspberry Robin rule 139302 spread `msiexec` over seven unbounded `.*`. All three now use bounded gaps and still match the obfuscated forms the articles describe.
2. **Rules that could never fire.** A Windows event always enters the stock rule tree at 60000, so a rule with no parent never sees one. 137713, 144908 and 144909 now hang from 61603, 60003 and 61612; 137715 and 137716 were removed because, once given a parent, they repeated 137714 and 137718. The ransomware correlation 144913 listed shadow-copy rules that load after it, which Wazuh ignores, so it hangs from the two FIM rules in its own file. The Cobalt Strike pipe rules hang from stock 61645, the level-0 rule that takes every Sysmon event 17 first.
3. **Rules that fired on every event of a kind.** 138202 raised level 12 for every Sysmon event; it now hangs from the stock rule for event 25 (process tampering), which is what the article tests, and leaves a browser's routine replacement of its own child processes to the level 3 record 109208. 139700 (every named pipe), 139705 to 139709 (every `sc.exe` run and generic curl use), the SharpHound article's rules for every LDAP connection and every zip file, the AsyncRAT and Lumma Stealer rules that match every .NET process loading the runtime, and the Amadey article's level-0 suppression of Suricata stream alerts were left out.
4. **Levels.** Lowered where a rule raised every routine event: readme.txt in ProgramData (138501), new and changed web scripts (139700, 139701), shortcut files (140900, 140901), systemd unit files (140309, 140310), PostgreSQL inserts and updates (143505, 143506), MongoDB inserts, reads and updates (144205 to 144207), Cilium per-flow events (145601 to 145605, 145611), and CreateRemoteThread outside System32 and Chrome (138200, now level 8). The two USB articles each show their base rules twice; the duplicates were removed and the base rules kept at level 5.
5. **Overlaps with this ruleset.** The crontab rule from the crypto-miner article repeats 135306 and 135307, and the Linux persistence rule no longer checks `/etc/group` and `/etc/gshadow`, which 135305 already raises.
6. **Decoders.** The Suricata article redefined Wazuh's `json` decoder to copy `src_ip` into `srcip`; it was not imported, because a second `json` decoder would add fields to every JSON event. The PostgreSQL decoder matched `statement:` anywhere in any log; it now requires the PostgreSQL log line shape its children already expect. The Imperva decoder never saw Imperva lines, because the generic CEF decoders claim them first; its file now starts with `00-` and a second parent handles the syslog form. The GravityZone article was dropped for the same reason, as `231900-gravityzone.xml` already covers GravityZone.
7. **Markup.** The PwnKit article's regex ended in a stray `</span>` from the page.

### Lists

`lists/kernel_control_commands` (root actions article), `lists/vulnerable-drivers` and `lists/malicious-drivers` (BYOVD article) are managed by this repository. The driver lists are the SHA-256 lists of the [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) project (Apache-2.0, `licenses/magicsword-io__LOLDrivers.txt`) in the article's `SHA256=<HASH>:loldrivers` format, and should be refreshed from that project from time to time. They match only where Sysmon records SHA-256 alone (`<HashAlgorithms>sha256</HashAlgorithms>`); with several algorithms in the Hashes field, a whole-value lookup cannot match. The article's audit keys (`passwd_access`, `shadow_access`, `history_access`, `ssh_access`) were added to `lists/audit-keys`. `seed-lists/security-services` (BYOVD) and `seed-lists/usb-drives` (Linux and macOS USB) are seed lists that each environment fills in; the USB rules raise every drive not on the list, but only on hosts where the article's collector has been installed.

### Testing

- `wazuh-analysisd -t` reports no warnings, and `tools/check-duplicates.py` and `tools/lint-rules.py` find nothing new.
- **Existing rules.** 2,210 events built from the conditions of every existing rule that shares a parent with a new rule were run on the manager with and without the new files. Two results changed, both intended: Sysmon event 25 and event 8 (CreateRemoteThread) now raise 138202 and 138200, where before no alert was raised.
- **New rules.** Generated events reached 196 of the 300 new rules that can be generated from their conditions. The rest use log formats the generator cannot build (audit, FIM, command output, syslog lines) or repeat conditions on one field. Hand-written samples cover the decoders, the audit, command-output and web rules, and the riskiest Windows rules: all 45 logtest samples reach their rules, and 13 of 14 injected Windows events (BYOVD, Cobalt Strike pipes, process tampering, Sliver, njRAT, Meduza, CrossLock, Kuiper) reach the new rules; the fourteenth, a Defender exclusion from the DarkWatchman article, is raised by the existing rule 995813 instead. A GravityZone CEF line, an sshd failure and a MariaDB line still reach their usual rules.
- The earlier client-application, identity, SaaS and web suites (1,537 events) all pass, and the 89-event regression set gives identical results on main and on this branch.
- Every PCRE2 pattern in both repositories was timed against those events and against long generated lines, using Python's regular expression engine. The new patterns are all fast after the changes above. Five existing rules were slow in that test on very long lines (12,000 characters): 132600 (Admin By Request), 700051, 700052 and 700137 (Tetragon) and 800001 (BlackSuit). They are listed under findings, with the result of measuring them again in PCRE2.

### Findings About the Existing Ruleset

These were found while testing. All three were dealt with later on 2026-12-22; [`FAULT_FIXES.md`](FAULT_FIXES.md#fault-fixes-on-2026-12-22) describes the changes.

- **Sysmon event 17.** `109100-win_sysmon_new_events.xml` overwrites stock 61646 to handle event 17, but stock 61645 (event 17, level 0) is tried first and takes every event 17. The six SOCFortress event-17 rules (116101 to 116106), which hung from 61646, therefore never fired. The same applied to 109208 for event 25, which stock 61653 takes first, and to the records for events 20, 21, 23 and 24.
- **Slow patterns.** 132600, 700051, 700052, 700137 and 800001 were reported as slow on very long lines. That measurement was made with Python's regular expression engine on whole log lines. Measured with the PCRE2 library that Wazuh uses, 132600, 700137 and 800001 take under two milliseconds on lines of up to 68,000 characters and were not changed. 700051 and 700052 could run for about 0.2 seconds on a crafted `ldapadd` command line and were rewritten.
- **Extortion-group rules.** Three of the n0n and The Gentlemen rules added on 22 December were taken first by existing rules, with or without the blog files loaded: 117798 took an archive written to the n0n staging folder (136805), 133208 took `vssadmin delete shadows` (136807) and 117698 took rclone (136814).

### Articles Reviewed on 2026-12-22

| Published | Article | File | Rules added | Notes |
|---|---|---|---:|---|
| 2026-12-17 | [Detecting and responding to NemesIIS remote code execution with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-nemesiis-remote-code-execution-with-wazuh/) | `rules/145700-nemesiis_iis.xml` | 16 | — |
| 2026-12-10 | [Monitoring Kubernetes network traffic with Wazuh and Cilium](https://wazuh.com/blog/monitoring-kubernetes-network-traffic-with-wazuh-and-cilium/) | `rules/145600-cilium_hubble.xml` | 18 | — |
| 2026-12-03 | [Detecting BYOVD attacks on Windows endpoints with Wazuh](https://wazuh.com/blog/detecting-byovd-attacks-on-windows-endpoints-with-wazuh/) | `rules/145500-byovd_drivers.xml` | 9 | — |
| 2025-09-09 | [Detecting and responding to Apos malware with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-apos-malware-with-wazuh/) | `rules/145400-apos.xml` | 6 | — |
| 2024-11-27 | [Snake keylogger detection with Wazuh](https://wazuh.com/blog/snake-keylogger-detection-with-wazuh/) | — | 0 | Already covered by 100300 to 100304 in 900000-cyber_defence_rules.xml. |
| 2024-11-22 | [Detecting PowerShell exploitation techniques in Windows using Wazuh](https://wazuh.com/blog/detecting-powershell-exploitation-techniques-in-windows-using-wazuh/) | `rules/145300-powershell_exploitation.xml` | 5 | — |
| 2024-11-13 | [Detect and respond to BlackSuit ransomware with Wazuh](https://wazuh.com/blog/detect-and-respond-to-blacksuit-ransomware-with-wazuh/) | — | 0 | Already covered by 800001 in 800000-malware.xml. |
| 2024-11-06 | [Integrating Bitdefender GravityZone with Wazuh](https://wazuh.com/blog/integrating-bitdefender-gravityzone-with-wazuh/) | — | 0 | Already covered by `231900-gravityzone.xml`. The article's decoder never saw GravityZone CEF lines, because the generic CEF decoders claim them first. |
| 2024-10-31 | [Detecting malicious URLs using Wazuh and URLhaus](https://wazuh.com/blog/detecting-malicious-urls-using-wazuh-and-urlhaus/) | `rules/145100-urlhaus.xml` | 1 | — |
| 2024-10-23 | [Detecting and responding to Lumma Stealer with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-lumma-stealer-with-wazuh/) | `rules/145000-lumma_stealer.xml` | 3 | Left out: matches every .NET process loading clrjit.dll; matches every .NET process loading mscorlib.ni.dll. |
| 2024-10-17 | [Ransomware protection on Windows with Wazuh](https://wazuh.com/blog/ransomware-protection-on-windows-with-wazuh/) | `rules/144900-windows_ransomware_protection.xml` | 14 | Left out: lowers stock 63104 (log cleared) to level 7; repeats 800205 (shadow copy deletion); repeats 910105 (shadow copy deletion); repeats 910106 (shadowcopy delete). |
| 2024-10-10 | [Detecting and responding to Latrodectus malware with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-latrodectus-malware-with-wazuh/) | `rules/144800-latrodectus.xml` | 4 | — |
| 2024-09-26 | [How Wazuh detects and responds to Mint Stealer](https://wazuh.com/blog/how-wazuh-detects-and-responds-to-mint-stealer/) | `rules/144700-mint_stealer.xml` | 4 | — |
| 2024-09-19 | [Detecting PureHVNC malware with Wazuh](https://wazuh.com/blog/detecting-purehvnc-malware-with-wazuh/) | `rules/144600-purehvnc.xml` | 7 | — |
| 2024-08-22 | [Daolpu infostealer detection and response with Wazuh](https://wazuh.com/blog/daolpu-infostealer-detection-and-response-with-wazuh/) | `rules/144500-daolpu_stealer.xml` | 3 | — |
| 2024-08-15 | [How to configure Rsyslog client to send events to Wazuh](https://wazuh.com/blog/how-to-configure-rsyslog-client-to-send-events-to-wazuh/) | — | 0 | Tutorial example: raises every Apache access at level 5. |
| 2024-07-31 | [Integrating Imperva cloud web application firewall (CWAF) with Wazuh](https://wazuh.com/blog/integrating-imperva-cloud-web-application-firewall-cwaf/) | `rules/144400-imperva_waf.xml` | 10 | — |
| 2024-07-04 | [Monitoring Windows resources with Performance Counters](https://wazuh.com/blog/monitoring-windows-resources-with-performance-counters/) | — | 0 | Operational monitoring (Windows performance counters), not a security detection. |
| 2024-06-27 | [Streamlining container image security with Grype and Wazuh](https://wazuh.com/blog/streamlining-container-image-security-with-grype-and-wazuh/) | `rules/144300-grype_containers.xml` | 7 | — |
| 2024-06-19 | [Monitoring MongoDB database using Wazuh](https://wazuh.com/blog/monitoring-mongodb-database-using-wazuh/) | `rules/144200-mongodb.xml` | 12 | — |
| 2024-06-14 | [Hunting for Linux credential access attacks with Wazuh](https://wazuh.com/blog/hunting-for-linux-credential-access-attacks-with-wazuh/) | `rules/144100-linux_credential_access.xml` | 6 | — |
| 2024-05-21 | [CHAVECLOAK malware detection and response with Wazuh](https://wazuh.com/blog/chavecloak-malware-detection-and-response-with-wazuh/) | `rules/144000-chavecloak.xml` | 5 | Left out: repeats 999602 (active response removed threat). |
| 2024-05-16 | [Detecting exploitation of XZ Utils vulnerability (CVE-2024-3094) with Wazuh](https://wazuh.com/blog/detecting-exploitation-of-xz-utils-vulnerability-cve-2024-3094-with-wazuh/) | `rules/143900-xz_utils_cve_2024_3094.xml` | 1 | — |
| 2024-05-09 | [Threat hunting using inventory data collected by Wazuh](https://wazuh.com/blog/detecting-threats-using-inventory-data/) | `rules/143800-inventory_threats.xml` | 6 | — |
| 2024-05-02 | [Integrating Mimecast with Wazuh](https://wazuh.com/blog/integrating-mimecast-with-wazuh/) | `rules/143700-mimecast.xml` | 16 | — |
| 2024-04-11 | [Kuiper ransomware detection and response with Wazuh](https://wazuh.com/blog/kuiper-ransomware-detection-and-response/) | `rules/143600-kuiper_ransomware.xml` | 9 | — |
| 2024-04-04 | [Monitoring PostgreSQL database with Wazuh](https://wazuh.com/blog/monitoring-postgresql-database-with-wazuh/) | `rules/143500-postgresql.xml` | 7 | — |
| 2024-03-27 | [Detecting and responding to Phobos ransomware using Wazuh](https://wazuh.com/blog/detecting-and-responding-to-phobos-ransomware-using-wazuh/) | `rules/143400-phobos_ransomware.xml` | 2 | — |
| 2024-03-01 | [Wazuh agent groups and centralized configuration](https://wazuh.com/blog/agent-groups-and-centralized-configuration/) | — | 0 | Operational monitoring (disk usage), not a security detection. |
| 2024-02-22 | [Monitoring AWS Managed Microsoft Active Directory with Wazuh](https://wazuh.com/blog/monitoring-aws-managed-microsoft-active-directory/) | `rules/143300-aws_managed_ad.xml` | 5 | — |
| 2024-02-15 | [Integrating SentinelOne XDR with Wazuh](https://wazuh.com/blog/integrating-sentinelone-xdr-with-wazuh/) | `rules/143200-sentinelone_api.xml` | 5 | Left out: repeats 232000-sentinelone.xml; repeats the SentinelOne syslog rules in 232000-sentinelone.xml. |
| 2024-02-08 | [Detecting AsyncRAT with Wazuh](https://wazuh.com/blog/detecting-asyncrat-with-wazuh/) | `rules/143100-asyncrat.xml` | 2 | Left out: matches every .NET process; matches every .NET process loading mscoree.dll. |
| 2024-02-02 | [Monitoring USB drives in macOS using Wazuh](https://wazuh.com/blog/monitoring-usb-drives-in-macos-using-wazuh/) | `rules/143000-macos_usb_drives.xml` | 4 | — |
| 2024-01-19 | [Monitoring network devices with Wazuh](https://wazuh.com/blog/monitoring-network-devices/) | — | 0 | Already covered by rules/220100-mikrotik.xml and its decoders; the article's decoder would compete with them. |
| 2024-01-11 | [Meduza Stealer detection and mitigation with Wazuh](https://wazuh.com/blog/meduza-stealer-detection-and-mitigation/) | `rules/142900-meduza_stealer.xml` | 5 | — |
| 2024-01-04 | [Detecting vulnerabilities in container images using Amazon ECR and Wazuh](https://wazuh.com/blog/detecting-vulnerabilities-in-container-images-using-amazon-ecr/) | `rules/142800-aws_ecr_vulnerabilities.xml` | 4 | — |
| 2023-12-13 | [Monitoring USB drives in Linux using Wazuh](https://wazuh.com/blog/monitoring-usb-drives-in-linux-using-wazuh/) | `rules/142700-linux_usb_drives.xml` | 2 | — |
| 2023-11-30 | [Empowering threat visibility with Wazuh and Maltiverse](https://wazuh.com/blog/maltiverse-empowering-threat-visibility/) | — | 0 | The rules alert on every DNS query and every proxied URL to feed the Maltiverse integration, and on every /tmp change; no detection of their own. |
| 2023-11-22 | [Container vulnerability scanning with Wazuh and Snyk](https://wazuh.com/blog/container-vulnerability-scanning-with-wazuh-and-snyk/) | `rules/142600-snyk_containers.xml` | 5 | — |
| 2023-11-15 | [Blackbit ransomware detection with Wazuh](https://wazuh.com/blog/blackbit-ransomware-detection-with-wazuh/) | — | 0 | Already covered: every rule is already present. |
| 2023-11-08 | [Integrating Cisco Secure Endpoint with Wazuh](https://wazuh.com/blog/integrating-cisco-secure-endpoint/) | `rules/142500-cisco_secure_endpoint_api.xml` | 5 | — |
| 2023-10-18 | [Cloud Security Posture Management on Microsoft Azure with Wazuh](https://wazuh.com/blog/cloud-security-posture-management-on-microsoft-azure/) | `rules/142400-azure_cspm.xml` | 6 | — |
| 2023-09-27 | [Extending Wazuh detection with Elastic Stack integration](https://wazuh.com/blog/detection-with-elastic-stack-integration/) | — | 0 | Already covered: every rule is already present. |
| 2023-09-07 | [Hunting for Windows credential access attacks with Wazuh](https://wazuh.com/blog/hunting-for-windows-credential-access-attacks/) | `rules/142300-windows_credential_access.xml` | 4 | — |
| 2023-08-31 | [Cloud Security Posture Management on Google Cloud Platform with Wazuh](https://wazuh.com/blog/cloud-security-posture-management/) | `rules/142200-gcp_cspm.xml` | 2 | — |
| 2023-08-25 | [Detecting Amadey malware with Wazuh](https://wazuh.com/blog/detecting-amadey-malware/) | `rules/142100-amadey.xml` | 5 | Left out: level-0 suppression of Suricata stream and app-layer alerts for every client. |
| 2023-08-17 | [Detecting njRAT malware with Wazuh](https://wazuh.com/blog/detecting-njrat-malware/) | `rules/142000-njrat.xml` | 8 | — |
| 2023-08-09 | [DarkWatchman RAT detection with Wazuh](https://wazuh.com/blog/darkwatchman-rat-detection/) | `rules/141900-darkwatchman_rat.xml` | 6 | — |
| 2023-07-28 | [CrossLock ransomware detection with Wazuh](https://wazuh.com/blog/crosslock-ransomware-detection/) | `rules/141800-crosslock_ransomware.xml` | 6 | Left out: repeats 910105 (shadow copy deletion); repeats 910107 (boot status policy); repeats 910108 (recovery disabled); repeats 910109 (backup catalog deleted). |
| 2023-07-21 | [Adversary emulation on GCP with Stratus Red Team and Wazuh](https://wazuh.com/blog/adversary-emulation-on-gcp-with-stratus-red-team-and-wazuh/) | `rules/141700-gcp_stratus_red_team.xml` | 5 | — |
| 2023-07-13 | [Nmap and ChatGPT security auditing with Wazuh](https://wazuh.com/blog/nmap-and-chatgpt-security-auditing/) | — | 0 | Demonstration of a custom scan script; reports every open port at level 3 to 6. |
| 2023-07-07 | [Detecting SharpHound Active Directory activities with Wazuh](https://wazuh.com/blog/detecting-sharphound-active-directory-activities/) | `rules/141600-sharphound.xml` | 5 | Left out: level-3 alert for every LDAP connection; level-3 alert for every zip file created. |
| 2023-06-29 | [Monitoring macOS resources with Wazuh](https://wazuh.com/blog/monitoring-macos-resources/) | — | 0 | Operational monitoring (CPU, memory, disk and network on macOS), not a security detection. |
| 2023-06-15 | [LimeRAT detection and response with Wazuh](https://wazuh.com/blog/limerat-detection/) | `rules/141500-limerat.xml` | 5 | — |
| 2023-06-08 | [Monitoring SFX archives with Wazuh](https://wazuh.com/blog/monitoring-sfx-archives-with-wazuh/) | `rules/141400-sfx_archives.xml` | 7 | — |
| 2023-06-01 | [Monitoring DHCP starvation attack with Suricata and Wazuh](https://wazuh.com/blog/monitoring-dhcp-starvation-attack-with-suricata-and-wazuh/) | `rules/141300-suricata_dhcp_starvation.xml` | 1 | — |
| 2023-05-24 | [Building IoC files for threat intelligence with Wazuh XDR](https://wazuh.com/blog/building-ioc-files-for-threat-intelligence-with-wazuh-xdr/) | — | 0 | Bookkeeping for an IoC-building script; no detection. |
| 2023-05-18 | [Monitoring VMware ESXi with Wazuh](https://wazuh.com/blog/monitoring-vmware-esxi-with-wazuh/) | `rules/141200-vmware_esxi.xml` | 20 | — |
| 2023-05-11 | [Conducting primary account number scan with Wazuh](https://wazuh.com/blog/conducting-primary-account-number-scan-with-wazuh/) | `rules/141100-pan_scan.xml` | 1 | — |
| 2023-05-04 | [Monitoring Linux resource usage with Wazuh](https://wazuh.com/blog/monitoring-linux-resource-usage-with-wazuh/) | — | 0 | Operational monitoring (CPU, memory and disk), not a security detection. |
| 2023-04-20 | [How to detect MeshAgent with Wazuh](https://wazuh.com/blog/how-to-detect-meshagent-with-wazuh/) | `rules/141000-meshagent.xml` | 6 | — |
| 2023-04-14 | [Hunting for suspicious Windows LNK files with Wazuh XDR](https://wazuh.com/blog/hunting-for-suspicious-windows-lnk-files-with-wazuh-xdr/) | `rules/140900-windows_lnk_files.xml` | 5 | — |
| 2023-04-05 | [Detecting Sliver C2 framework with Wazuh](https://wazuh.com/blog/detecting-sliver-c2-framework-with-wazuh/) | `rules/140800-sliver_c2.xml` | 3 | Left out: repeats 999802 (Downloads FIM); repeats 999803 (Downloads FIM). |
| 2023-03-30 | [Venom RAT detection with Wazuh](https://wazuh.com/blog/venom-rat-detection-with-wazuh/) | `rules/140700-venom_rat.xml` | 4 | — |
| 2023-03-23 | [Detecting BlackCat ransomware with Wazuh](https://wazuh.com/blog/detecting-blackcat-ransomware-with-wazuh/) | `rules/140600-blackcat_ransomware.xml` | 3 | Left out: repeats 910106 (wmic shadowcopy delete); repeats 910108 (recovery disabled). |
| 2023-03-16 | [Detecting and blocking Cacti remote code execution vulnerability (CVE-2022-46169) with Wazuh](https://wazuh.com/blog/detecting-and-blocking-cacti-remote-code-execution-vulnerability-cve-2022-46169-with-wazuh/) | `rules/140500-cacti_cve_2022_46169.xml` | 2 | — |
| 2023-03-09 | [Detecting Vidar infostealer with Wazuh](https://wazuh.com/blog/detecting-vidar-infostealer-with-wazuh/) | `rules/140400-vidar_stealer.xml` | 3 | — |
| 2023-03-02 | [Monitoring USB drives in Windows using Wazuh](https://wazuh.com/blog/monitoring-usb-drives-in-windows-using-wazuh/) | — | 0 | Already covered by the opt-in USB rule 136501 (air-gapped article) and the DLP USB storage rules. |
| 2023-02-23 | [Detecting common Linux persistence techniques with Wazuh](https://wazuh.com/blog/detecting-common-linux-persistence-techniques-with-wazuh/) | `rules/140300-linux_persistence.xml` | 11 | Left out: repeats 140600 (authorized_keys added) from the crypto-miner article; repeats 140601 (authorized_keys modified) from the crypto-miner article. |
| 2023-02-16 | [How to detect RedLine Infostealer with Wazuh](https://wazuh.com/blog/how-to-detect-redline-infostealer-with-wazuh/) | `rules/140200-redline_stealer.xml` | 4 | Left out: repeats stock 92204. |
| 2023-02-09 | [Adversary emulation on AWS with Stratus Red Team and Wazuh](https://wazuh.com/blog/adversary-emulation-on-aws-with-stratus-red-team-and-wazuh/) | `rules/140100-aws_stratus_red_team.xml` | 5 | — |
| 2023-02-02 | [How to detect Active Directory attacks with Wazuh [Part 2 of 2]](https://wazuh.com/blog/how-to-detect-active-directory-attacks-with-wazuh-part-2/) | `rules/140000-ad_attacks_part2.xml` | 2 | Left out: LSASS access with 0x1010 is detected by stock 0945-sysmon_id_10.xml; repeats the ntdsutil rule in the 100100 MITRE file. |
| 2023-01-26 | [Monitoring remote OpenVPN connections with GeoIP and Wazuh XDR](https://wazuh.com/blog/monitoring-remote-openvpn-connections-with-geoip-and-wazuh-xdr/) | `rules/139900-openvpn_geoip.xml` | 2 | — |
| 2023-01-19 | [How to detect Active Directory attacks with Wazuh [Part 1 of 2]](https://wazuh.com/blog/how-to-detect-active-directory-attacks-with-wazuh-part-1-of-2/) | `rules/139800-ad_attacks_part1.xml` | 2 | Left out: DCSync is already detected by 300001-win_sigma_rules_builtin.xml; suppression for 142000. |
| 2023-01-12 | [Detecting hoaxshell with Wazuh](https://wazuh.com/blog/detecting-hoaxshell-with-wazuh/) | — | 0 | Already covered by the PowerShell rules in 101300-win_powershell_rules.xml (101304, 101311). |
| 2023-01-05 | [Web shell attack detection with Wazuh](https://wazuh.com/blog/web-shell-attack-detection-with-wazuh/) | `rules/139700-web_shells.xml` | 8 | — |
| 2022-12-28 | [Detecting Apache Text4Shell (CVE-2022-42889) with Wazuh](https://wazuh.com/blog/detecting-apache-text4shell-cve-2022-42889-with-wazuh/) | `rules/139600-text4shell.xml` | 1 | — |
| 2022-12-22 | [STRRAT detection with Wazuh](https://wazuh.com/blog/strrat-detection-with-wazuh/) | `rules/139500-strrat.xml` | 6 | — |
| 2022-12-19 | [Chaos malware: Detecting using Wazuh](https://wazuh.com/blog/chaos-malware-detecting-using-wazuh/) | `rules/139400-chaos_malware.xml` | 4 | — |
| 2022-11-24 | [Docker container security monitoring with Wazuh](https://wazuh.com/blog/docker-container-security-monitoring-with-wazuh/) | — | 0 | Operational monitoring (container CPU, memory and health), not a security detection. |
| 2022-11-17 | [Using Wazuh to detect Raspberry Robin worms](https://wazuh.com/blog/using-wazuh-to-detect-raspberry-robin-worms/) | `rules/139300-raspberry_robin.xml` | 5 | Left out: repeats stock 92046 (fodhelper UAC bypass). |
| 2022-11-11 | [Responding to network attacks with Suricata and Wazuh XDR](https://wazuh.com/blog/responding-to-network-attacks-with-suricata-and-wazuh-xdr/) | `rules/139200-suricata_network_response.xml` | 2 | — |
| 2022-10-28 | [Detecting web attacks using Wazuh and teler](https://wazuh.com/blog/detecting-web-attacks-using-wazuh-and-teler/) | `rules/139100-teler_web_attacks.xml` | 3 | — |
| 2022-10-19 | [Using Wazuh to detect Remcos RAT](https://wazuh.com/blog/using-wazuh-to-detect-remcos-rat/) | `rules/139000-remcos_rat.xml` | 3 | — |
| 2022-09-29 | [RapperBot botnet detection and mitigation with Wazuh](https://wazuh.com/blog/rapperbot-botnet-detection-and-mitigation-with-wazuh/) | `rules/138900-rapperbot_botnet.xml` | 5 | Left out: repeats 999800 (/home FIM); repeats 999801 (/home FIM). |
| 2022-09-23 | [Detecting Lockbit 3.0 ransomware with Wazuh](https://wazuh.com/blog/detecting-lockbit-3-0-ransomware-with-wazuh/) | — | 0 | Already covered by the copies of this article's rules in the MITRE files (100520, 110118, 111141 to 111144) and the Downloads FIM rules (999802, 999803). |
| 2022-09-15 | [How to detect and mitigate Panchan botnet using Wazuh](https://wazuh.com/blog/how-to-detect-and-mitigate-panchan-botnet-using-wazuh/) | `rules/138800-panchan_botnet.xml` | 6 | — |
| 2022-09-08 | [Detecting illegitimate crypto miners on Linux endpoints](https://wazuh.com/blog/detecting-illegitimate-crypto-miners-on-linux-endpoints/) | `rules/138700-linux_crypto_miners.xml` | 3 | — |
| 2022-09-01 | [Detecting Windows Screensaver persistence attack with Wazuh](https://wazuh.com/blog/detecting-windows-screensaver-persistence-attack-with-wazuh/) | `rules/138600-screensaver_persistence.xml` | 2 | — |
| 2022-08-25 | [How to detect Black Basta malware with Wazuh](https://wazuh.com/blog/how-to-detect-black-basta-malware-with-wazuh/) | `rules/138500-black_basta.xml` | 3 | Left out: repeats 910105 (shadow copy deletion). |
| 2022-08-18 | [Detecting Dirty Pipe vulnerability with Wazuh (CVE-2022-0847)](https://wazuh.com/blog/detecting-dirty-pipe-vulnerability-with-wazuh-cve-2022-0847/) | `rules/138400-dirty_pipe.xml` | 1 | — |
| 2022-08-04 | [Using Wazuh to detect BPFDoor malware](https://wazuh.com/blog/using-wazuh-to-detect-bpfdoor-malware/) | `rules/138300-bpfdoor.xml` | 1 | — |
| 2022-07-29 | [Detecting and removing WhisperGate malware](https://wazuh.com/blog/detecting-and-removing-whispergate-malware/) | — | 0 | The hash rules are replaced by entries in `lists/malicious-ioc/malware-hashes` (stock rule 99901); the FIM rules repeat 999802 and 999803. |
| 2022-07-22 | [Detecting process injection attacks with Wazuh](https://wazuh.com/blog/detecting-process-injection-attacks-with-wazuh/) | `rules/138200-process_injection.xml` | 3 | — |
| 2022-07-14 | [Detecting Follina (CVE-2022-30190) attack with Wazuh](https://wazuh.com/blog/detecting-follina-cve-2022-30190-attack-with-wazuh/) | `rules/138100-follina.xml` | 2 | On review (2026-12-23): 138100 as published raised level 12 for any process an Office application starts. It now needs the child to be `msdt.exe`. |
| 2022-07-07 | [Detecting PsExec usage with Wazuh](https://wazuh.com/blog/detecting-psexec-usage-with-wazuh/) | — | 0 | Already covered: PsExec EULA acceptance (900000), the stock PsExec rules and the PSEXESVC pipe rule added from the Active Directory part 2 article. |
| 2022-06-15 | [Detecting Cobalt Strike beacons using Wazuh](https://wazuh.com/blog/detecting-cobalt-strike-beacons-using-wazuh/) | `rules/138000-cobalt_strike.xml` | 3 | Left out: depends on 139705; generic curl rule; level-0 rule for every sc.exe run would hide other sc.exe detections; level-3 alert for every named pipe; the Cobalt Strike pipe rules hang from 61646 instead; repeats stock 92218. |
| 2022-06-09 | [Monitoring commonly abused Windows utilities](https://wazuh.com/blog/monitoring-commonly-abused-windows-utilities/) | — | 0 | Already covered by the MITRE technique rules (nltest, bcdedit, vssadmin, attrib and schtasks in the 100100 file). |
| 2022-06-02 | [Monitoring Windows task scheduler to detect attack persistence](https://wazuh.com/blog/monitoring-windows-task-scheduler-to-detect-attack-persistence/) | — | 0 | Already covered by the MITRE scheduled-task rules and the stock Windows event 4698 rules; the remaining rules read the output of a demonstration script. |
| 2022-05-24 | [Detecting XLL files used for dropping FIN7 JSSLoader with Wazuh](https://wazuh.com/blog/detecting-xll-files-used-for-dropping-fin7-jssloader-with-wazuh/) | `rules/137900-fin7_jssloader_xll.xml` | 8 | — |
| 2022-05-20 | [Detecting Pandora Ransomware with Wazuh](https://wazuh.com/blog/detecting-pandora-ransomware-with-wazuh/) | — | 0 | The hash rules are replaced by entries in `lists/malicious-ioc/malware-hashes` (stock rule 99901); the shadow-copy rule repeats 910105. |
| 2022-04-29 | [Adversary emulation with CALDERA and Wazuh](https://wazuh.com/blog/adversary-emulation-with-caldera-and-wazuh/) | `rules/137800-caldera_emulation.xml` | 1 | Left out: repeats 100734 (Tshark packet capture); repeats 132500 (BITS download and execution). |
| 2022-04-21 | [Detecting Sysjoker backdoor malware with Wazuh](https://wazuh.com/blog/detecting-sysjoker-backdoor-malware-with-wazuh/) | `rules/137700-sysjoker.xml` | 23 | — |
| 2022-04-13 | [Detecting Spring4Shell (CVE-2022-22965) with Wazuh](https://wazuh.com/blog/detecting-spring4shell-cve-2022-22965-with-wazuh/) | `rules/137600-spring4shell.xml` | 2 | — |
| 2022-03-29 | [Detecting and responding to malicious files using CDB lists and active response](https://wazuh.com/blog/detecting-and-responding-to-malicious-files-using-cdb-lists-and-active-response/) | — | 0 | Already covered by stock rule 99901 and the active-response rules 999602 and 999603. |
| 2022-03-07 | [Emulation of ATT&CK techniques and detection with Wazuh](https://wazuh.com/blog/emulation-of-attck-techniques-and-detection-with-wazuh/) | — | 0 | Already covered: the rules match sysmon-modular technique tags; the same techniques are detected by the MITRE technique files (100100 to 121101). |
| 2022-03-02 | [Detecting PwnKit (CVE-2021-4034) with Wazuh](https://wazuh.com/blog/detecting-pwnkit-cve-2021-4034-with-wazuh/) | `rules/137500-pwnkit.xml` | 2 | — |
| 2022-02-17 | [Monitoring Docker container logs with Wazuh](https://wazuh.com/blog/monitoring-docker-container-logs-with-wazuh/) | — | 0 | Demonstration only: raises every successful HTTP GET from a container at level 5. |
| 2022-02-04 | [Detecting known bad actors with Wazuh and AbuseIPDB](https://wazuh.com/blog/detecting-known-bad-actors-with-wazuh-and-abuseipdb/) | — | 0 | Already covered by rules/101350-abuseipdb.xml for the AbuseIPDB integration. |
| 2021-12-17 | [Detecting Log4Shell with Wazuh](https://wazuh.com/blog/detecting-log4shell-with-wazuh/) | `rules/137400-log4shell.xml` | 2 | — |
| 2020-11-13 | [Monitoring GKE audit logs](https://wazuh.com/blog/monitoring-gke-audit-logs/) | `rules/137300-gke_audit_logs.xml` | 3 | — |
| 2020-07-09 | [Emotet malware detection with Wazuh](https://wazuh.com/blog/emotet-malware-detection/) | — | 0 | Already covered: encoded PowerShell is detected by 101408 and the MITRE PowerShell rules; the article relies on sysmon-modular rule names. |
| 2020-06-25 | [Detecting Metasploit attacks](https://wazuh.com/blog/detecting-metasploit-attacks/) | `rules/137200-metasploit.xml` | 2 | — |
| 2020-04-30 | [Creating decoders and rules from scratch](https://wazuh.com/blog/creating-decoders-and-rules-from-scratch/) | — | 0 | Tutorial example: the stock FortiGate decoders and rules already cover FortiGate logins. |
| 2020-03-20 | [Monitor Office 365 with Wazuh](https://wazuh.com/blog/monitor-office-365-with-wazuh/) | — | 0 | Already covered: every rule is already present. |
| 2020-03-05 | [How to monitor folder access on Windows](https://wazuh.com/blog/how-to-monitor-folder-access-on-windows/) | `rules/137100-windows_folder_access.xml` | 2 | — |
| 2019-11-29 | [Monitoring root actions on Linux using Auditd and Wazuh](https://wazuh.com/blog/monitoring-root-actions-on-linux-using-auditd-and-wazuh/) | `rules/137000-root_actions_auditd.xml` | 2 | — |
| 2019-10-24 | [How to Send Email Notifications](https://wazuh.com/blog/how-to-send-email-notifications-with-wazuh/) | — | 0 | Tutorial example: repeats stock rule 5710 and escalates 30310 without conditions. |
| 2019-10-10 | [How to forward Android syslog to Wazuh](https://wazuh.com/blog/how-to-forward-android-syslog-to-wazuh/) | `rules/136900-android_syslog.xml` | 1 | — |
| 2019-05-16 | [Learn to detect threats on Windows by monitoring Sysmon events](https://wazuh.com/blog/learn-to-detect-threats-on-windows-by-monitoring-sysmon-events/) | — | 0 | Already covered: mimikatz is detected by the MITRE credential-dumping rules (100100 file) and the stock LSASS-access rules (0945-sysmon_id_10.xml), which do not depend on the file name. |
| 2018-12-14 | [Scheduling remote commands for Wazuh agents](https://wazuh.com/blog/scheduling-remote-commands-for-wazuh-agents/) | — | 0 | Operational monitoring (disk usage), not a security detection; resource monitoring belongs in the monitoring platform. |
| 2018-09-28 | [Monitoring AWS environments with Wazuh](https://wazuh.com/blog/monitoring-aws-environments-with-wazuh/) | — | 0 | Already covered: the stock GuardDuty rules raise every finding by its severity. |
| 2017-06-22 | [Using OSINT to create CDB lists and block malicious IPs](https://wazuh.com/blog/using-osint-to-create-cdb-lists/) | — | 0 | Already covered: every rule is already present. |
| 2017-05-30 | [Using Wazuh to monitor Sysmon events](https://wazuh.com/blog/using-wazuh-to-monitor-sysmon-events/) | — | 0 | Obsolete: uses the sysmon.* fields of a Sysmon decoder that Wazuh replaced with eventchannel decoding. |
| 2016-05-12 | [Report Windows Firewall events through Event Channel](https://wazuh.com/blog/report-windows-firewall-status-event-channel/) | — | 0 | Obsolete: hangs from rule 18101, which only matches the pre-eventchannel Windows log format. |
| 2016-05-03 | [File Integrity Monitoring and Windows security policies](https://wazuh.com/blog/file-integrity-monitoring-windows-user-groups/) | — | 0 | Obsolete: written for the pre-eventchannel Windows log format; its parent rule 90000 no longer exists. |
| 2016-04-11 | [Root user access monitoring with OSSEC](https://wazuh.com/blog/root-user-access-monitoring-with-ossec/) | — | 0 | Obsolete: an OSSEC-era rule with no conditions that raised level 9 for every audit event (516). |
