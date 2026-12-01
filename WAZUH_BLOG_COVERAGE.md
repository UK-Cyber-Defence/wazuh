# Wazuh Engineering Blog Coverage

**Reviewed:** 2026-12-01 (UTC)
**Scope:** every article in the [Wazuh engineering blog](https://wazuh.com/blog/category/engineering/) published between 2024-12-01 and 2026-11-30 (97 articles)

## Summary

68 articles contained rules that were missing from this ruleset. Their 490 missing rules have been added, one file per article, as `rules/wazuh-blog-<ID>-<topic>.xml`, with IDs from 130000 to 136799 (100 per article). 8 articles describe rules this ruleset already had. 21 articles contain no Wazuh rules: they cover integrations, dashboards, vulnerability detection or platform topics.

A blog rule was treated as already present when a rule in this repository, the private client repository or the stock Wazuh 4.14 ruleset has the same matching conditions under the same parent. The following blog rules were not repeated for that reason or because an equivalent already exists:

- The Downloads-folder FIM rules and the active-response removal rules that many malware articles repeat (already in `900000-cyber_defence_rules.xml`: 999802, 999803, 999602, 999603).
- The YARA decoders and YARA result rules that many malware articles repeat. This ruleset already decodes YARA output with `decoders/yara_decoders.xml` (rules 200100 to 200103) and `decoders/local_decoder.xml` (rules 999900 to 999903). Adding the blog's `yara_decoder` would have no effect because the existing decoder matches the same lines first.
- The per-article known-malware-hash rules. Their SHA-256 hashes (55 in total, from the Lynx, Sosano, InvisibleFerret, XWorm, Auto-color, Koske and REVSTEALER articles) have been added to `lists/malicious-ioc/malware-hashes`, which stock rule 99901 already checks on every FIM file addition or change.
- The Sysmon for Linux base rules in the Koske, InvisibleFerret and Auto-color articles, which `114131-sysmon_for_linux_rules.xml` already provides. Rules that chained to them now chain to the 114131 equivalents.
- The Tetragon article, because `700000-tetragon.xml` already monitors Tetragon through JSON ingestion.

## How the Rules Were Added

Each file keeps the article's rule logic, levels, descriptions and MITRE mappings, and marks every rule with its original blog rule ID. Parent references point to the renumbered rules, to stock Wazuh rules, or to the matching rules already in this repository. Decoders that an article needs are in `decoders/wazuh-blog-<topic>_decoders.xml`.

The `wazuh-blog-` prefix makes these files load after every other rule file, including the private `client_rules.xml`. Wazuh uses the first child rule that matches, so existing detections, SOC-wide suppressions and client suppressions keep precedence, and the new rules only see events that no existing rule claims.

The rules depend on the log sources, agent settings or integrations each article describes (for example Sysmon, auditd keys, FIM directories, Zeek, Coraza, Vault, Kyverno, MongoDB Atlas or Snowflake). Without that configuration they load but never match.

Four changes were made to the article code:

1. **Zeek** (both Zeek articles). The articles add 47 child decoders to Wazuh's stock `json` decoder. Several of them match generic keys such as `"query"`, `"name"`, `"version"` and `"service"`, so they would add fields to Office 365, Azure, AWS and other JSON events and run on every JSON event. Wazuh's JSON decoder already extracts every Zeek key, so the Zeek rules use the native names (`query`, `answers`, `conn_state`, `validation_status`, `TTLs`, `AA`, `id.orig_h`, `id.resp_h`, `id.orig_p`, `id.resp_p`) and the decoders are not installed. The Zeek base rule also requires a `zeek` log location and a `ts` field, so it no longer claims every JSON event.
2. **Zeek DNS spoofing.** The low-TTL rule's pattern was not anchored and matched any TTL. It now matches when the first TTL is below 60 seconds.
3. **Coraza WAF.** The repeated-detection rule counted any alert in the stock `web_attack` group. It now counts only the Coraza detections.
4. **Admin By Request.** The article's rule file has an unclosed `</mitre>` tag, which stops Wazuh loading it. The tag is closed.

## Lists

`lists/revstealer-domains` and `lists/revstealer-polygon-rpc` are indicator lists from the REVSTEALER article and are managed by this repository.

The lists in `seed-lists/` hold values each environment maintains itself: trusted addresses, approved USB devices, service identities, protected services, DNS resolvers, and lists filled from external feeds. `deploy.sh` installs a seed list only if the file does not exist on the manager, and never overwrites or removes it. The seed copies contain placeholders or the article's examples:

| List | Used by | Placeholder until maintained |
|---|---|---|
| `trusted-ips` | 133300, 133301 (AWS console login) | 192.0.2.1 |
| `trusted_aws_ips`, `aws_service_identities` | 135700, 135702, 135704, 135705 (AWS access key compromise) | 192.0.2.1, example user |
| `approved-transfer-media` | 136500, 136501 (air-gapped USB control) | example device ID |
| `protected-services` | 136704 (Linux impact) | wazuh-agent, auditd |
| `Allowed_dnsresolvers` | 134702, 134703 (Zeek DNS spoofing) | 8.8.8.8, 8.8.4.4, 1.1.1.1 and the article's other public resolvers |
| `phishing_urls`, `phishing_domains`, `phishing_ips`, `phishing_md5s` | 134301 to 134304 (phishing with Shuffle) | one `.test` example each; the article fills them from URLhaus, sebsauvage, NERD and MalwareBazaar |

Until the allowlists hold real values, the "not on the allowlist" rules fire on every matching event: every AWS console login (133301, level 12), every `GetCallerIdentity` or `GetSessionToken` call (135700, level 8), every USB disk connection (136501, level 12) and every DNS answer from a resolver not listed (134702, 134703).

## Articles

| Published | Article | File | Rules added | Notes |
|---|---|---|---:|---|
| 2026-11-19 | [Detecting common Linux impact techniques with Wazuh](https://wazuh.com/blog/detecting-common-linux-impact-techniques-with-wazuh/) | `rules/wazuh-blog-136700-linux_impact.xml` | 16 | — |
| 2026-11-12 | [Detecting APT repository tampering on Ubuntu with Wazuh](https://wazuh.com/blog/detecting-apt-repository-tampering-on-ubuntu-with-wazuh/) | `rules/wazuh-blog-136600-apt_repository_tampering.xml` | 7 | — |
| 2026-11-05 | [Detecting threats in an air-gapped environment with Wazuh](https://wazuh.com/blog/detecting-threats-in-an-air-gapped-environment-with-wazuh/) | `rules/wazuh-blog-136500-air_gapped.xml` | 5 | Already covered: 1 YARA integration helpers |
| 2026-10-29 | [Detecting PHP2Shell remote code execution with Wazuh](https://wazuh.com/blog/detecting-php2shell-remote-code-execution-with-wazuh/) | `rules/wazuh-blog-136400-php2shell.xml` | 6 | — |
| 2026-10-15 | [Detecting and responding to REVSTEALER malware with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-revstealer-malware-with-wazuh/) | `rules/wazuh-blog-136300-revstealer.xml` | 21 | Already covered: 1 known-hash rule (hashes added to malicious-ioc list, stock rule 99901) |
| 2026-10-08 | [Detecting eBPF-based attacks on Linux endpoints with Wazuh](https://wazuh.com/blog/detecting-ebpf-based-attacks-on-linux-endpoints-with-wazuh/) | `rules/wazuh-blog-136200-ebpf_attacks.xml` | 7 | — |
| 2026-10-01 | [Monitoring Kyverno policy violations with Wazuh](https://wazuh.com/blog/monitoring-kyverno-policy-violations-with-wazuh/) | `rules/wazuh-blog-136100-kyverno.xml` | 16 | — |
| 2026-09-24 | [Detecting common Windows privilege escalation techniques with Wazuh](https://wazuh.com/blog/detecting-common-windows-privilege-escalation-techniques-with-wazuh/) | `rules/wazuh-blog-136000-windows_privilege_escalation.xml` | 6 | — |
| 2026-09-17 | [Securing web applications with Coraza WAF and Wazuh](https://wazuh.com/blog/securing-web-applications-with-coraza-waf-and-wazuh/) | `rules/wazuh-blog-135900-coraza_waf.xml` | 9 | — |
| 2026-09-10 | [Detecting Windows attacks with Microsoft Defender ASR and Wazuh ](https://wazuh.com/blog/detecting-windows-attacks-with-microsoft-defender-asr-and-wazuh/) | `rules/wazuh-blog-135800-defender_asr.xml` | 7 | — |
| 2026-09-03 | [Detecting AWS access key compromise with Wazuh](https://wazuh.com/blog/detecting-aws-access-key-compromise-with-wazuh/) | `rules/wazuh-blog-135700-aws_access_key_compromise.xml` | 6 | — |
| 2026-08-20 | [Detecting Langflow CVE-2026-33017 exploitation with Wazuh](https://wazuh.com/blog/detecting-cve-2026-33017-exploitation-in-langflow-with-wazuh/) | `rules/wazuh-blog-135600-langflow_cve_2026_33017.xml` | 6 | — |
| 2026-08-13 | [Detecting unauthorized SUID and SGID binaries with Wazuh](https://wazuh.com/blog/detecting-unauthorized-suid-and-sgid-binaries-with-wazuh/) | `rules/wazuh-blog-135500-suid_sgid_binaries.xml` | 3 | — |
| 2026-08-06 | [Scanning Kubernetes infrastructure against CIS Benchmark with Wazuh](https://wazuh.com/blog/scanning-kubernetes-infrastructure-against-cis-benchmark-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2026-07-30 | [Automating security reporting and response with Wazuh and Shuffle](https://wazuh.com/blog/automating-security-reporting-and-response-with-wazuh-and-shuffle/) | — | 0 | No Wazuh rules in the article. |
| 2026-07-23 | [Monitoring end-of-life software with Wazuh](https://wazuh.com/blog/monitoring-end-of-life-software-with-wazuh/) | `rules/wazuh-blog-135400-end_of_life_software.xml` | 4 | — |
| 2026-07-16 | [Detecting common Linux privilege escalation techniques with Wazuh](https://wazuh.com/blog/detecting-common-linux-privilege-escalation-techniques-with-wazuh/) | `rules/wazuh-blog-135300-linux_privilege_escalation.xml` | 17 | — |
| 2026-07-13 | [Real-time threat correlation with Wazuh and OpenCTI](https://wazuh.com/blog/real-time-threat-correlation-with-wazuh-and-opencti/) | `rules/wazuh-blog-135200-opencti_correlation.xml` | 6 | — |
| 2026-07-02 | [Defending against the RoguePlanet vulnerability with Wazuh](https://wazuh.com/blog/defending-against-the-rogueplanet-vulnerability-with-wazuh/) | `rules/wazuh-blog-135100-rogueplanet.xml` | 11 | — |
| 2026-06-25 | [Detecting Stratus Red Team adversary emulation on Microsoft Azure with Wazuh](https://wazuh.com/blog/detecting-stratus-red-team-adversary-emulation-on-microsoft-azure-with-wazuh/) | `rules/wazuh-blog-135000-azure_stratus_red_team.xml` | 8 | — |
| 2026-06-18 | [Managing shadow IT with Wazuh](https://wazuh.com/blog/managing-shadow-it-with-wazuh/) | `rules/wazuh-blog-134900-shadow_it.xml` | 4 | — |
| 2026-06-04 | [Threat hunting with Agentic AI and Wazuh](https://wazuh.com/blog/threat-hunting-with-agentic-ai/) | — | 0 | No Wazuh rules in the article. |
| 2026-05-28 | [Monitoring MongoDB Atlas with Wazuh](https://wazuh.com/blog/monitoring-mongodb-atlas-with-wazuh/) | `rules/wazuh-blog-134800-mongodb_atlas.xml` | 11 | — |
| 2026-05-14 | [Enforcing secure forensic archive with Wazuh and Shuffle](https://wazuh.com/blog/enforcing-secure-forensic-archive-with-wazuh-and-shuffle/) | — | 0 | No Wazuh rules in the article. |
| 2026-05-07 | [Detecting DNS spoofing attacks with Wazuh](https://wazuh.com/blog/detecting-dns-spoofing-attacks-with-wazuh/) | `rules/wazuh-blog-134700-zeek_dns_spoofing.xml` | 5 | Already covered: 2 already in our ruleset or stock |
| 2026-05-06 | [Wazuh integration with Shuffle](https://wazuh.com/blog/wazuh-integration-with-shuffle/) | — | 0 | Already covered. every rule is already present |
| 2026-04-30 | [Detecting Kubernetes attacks with Wazuh](https://wazuh.com/blog/detecting-kubernetes-attacks-with-wazuh-2/) | `rules/wazuh-blog-134600-kubernetes_attacks.xml` | 16 | — |
| 2026-04-23 | [Detecting Kubernetes misconfigurations with KubeLinter and Wazuh](https://wazuh.com/blog/detecting-kubernetes-with-kubelinter-and-wazuh/) | `rules/wazuh-blog-134500-kubelinter.xml` | 9 | — |
| 2026-04-16 | [Detecting and responding to BQTLock ransomware with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-bqtlock-ransomware-with-wazuh/) | `rules/wazuh-blog-134400-bqtlock_ransomware.xml` | 9 | Already covered: 1 known-hash rule (hashes added to malicious-ioc list, stock rule 99901); 2 already in our ruleset or stock |
| 2026-04-09 | [Automating Linux endpoint hardening with Wazuh](https://wazuh.com/blog/automating-linux-endpoint-hardening-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2026-04-01 | [Detecting phishing attacks with Wazuh and Shuffle](https://wazuh.com/blog/detecting-phishing-attacks-with-wazuh-and-shuffle/) | `rules/wazuh-blog-134300-phishing_shuffle.xml` | 5 | — |
| 2026-03-26 | [Monitoring HashiCorp Vault activities with Wazuh](https://wazuh.com/blog/monitoring-hashicorp-vault-activities-with-wazuh/) | `rules/wazuh-blog-134200-hashicorp_vault.xml` | 21 | — |
| 2026-03-19 | [Enriching Wazuh vulnerability detection with Google Gemini integration](https://wazuh.com/blog/enriching-wazuh-vulnerability-detection-with-google-gemini-integration/) | `rules/wazuh-blog-134100-gemini_vulnerability_enrichment.xml` | 4 | — |
| 2026-03-12 | [Detecting and responding to GreenBlood ransomware with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-greenblood-ransomware-with-wazuh/) | `rules/wazuh-blog-134000-greenblood_ransomware.xml` | 9 | Already covered: 2 already in our ruleset or stock; 4 YARA integration helpers |
| 2026-03-05 | [Detecting DNS tunneling attacks with Wazuh](https://wazuh.com/blog/detecting-dns-tunneling-attacks-with-wazuh/) | `rules/wazuh-blog-133900-dns_tunneling_attacks.xml` | 8 | — |
| 2026-02-26 | [Detecting and responding to Salat stealer with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-salat-stealer-with-wazuh/) | `rules/wazuh-blog-133800-salat_stealer.xml` | 6 | Already covered: 2 already in our ruleset or stock |
| 2026-02-23 | [Auditing Kubernetes with Wazuh](https://wazuh.com/blog/auditing-kubernetes-with-wazuh/) | `rules/wazuh-blog-133700-kubernetes_audit.xml` | 5 | — |
| 2026-02-19 | [Automating Windows endpoint hardening with Wazuh ](https://wazuh.com/blog/automating-windows-endpoint-hardening-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2026-02-09 | [Monitoring access control violations with Open Policy Agent (OPA) and Wazuh](https://wazuh.com/blog/monitoring-access-control-violations-with-open-policy-agent-opa-and-wazuh/) | `rules/wazuh-blog-133600-open_policy_agent.xml` | 11 | — |
| 2026-01-29 | [Incident management with Wazuh and Rootly](https://wazuh.com/blog/incident-management-with-wazuh-and-rootly/) | — | 0 | Already covered. The only rule is identical to stock rule 60122. |
| 2026-01-22 | [Detecting and responding to Rhadamanthys stealer with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-rhadamanthys-stealer-with-wazuh/) | `rules/wazuh-blog-133500-rhadamanthys_stealer.xml` | 10 | Already covered: 2 already in our ruleset or stock |
| 2026-01-12 | [Open source software as the future of cybersecurity ](https://wazuh.com/blog/open-source-software-as-the-future-of-cybersecurity/) | — | 0 | No Wazuh rules in the article. |
| 2025-12-26 | [Detecting and responding to Cephalus ransomware with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-cephalus-ransomware-with-wazuh/) | `rules/wazuh-blog-133400-cephalus_ransomware.xml` | 5 | Already covered: 2 already in our ruleset or stock; 4 YARA integration helpers |
| 2025-12-18 | [Detecting React CVE-2025-55182 RCE vulnerability with Wazuh](https://wazuh.com/blog/detecting-react-cve-2025-55182-rce-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-12-11 | [Automated password rotation with Wazuh and Shuffle](https://wazuh.com/blog/automated-password-rotation-with-wazuh-and-shuffle/) | `rules/wazuh-blog-133300-aws_console_login_password_rotation.xml` | 2 | — |
| 2025-12-05 | [Detecting Next.js CVE-2025-66478 RCE vulnerability with Wazuh](https://wazuh.com/blog/detecting-next-js-cve-2025-66478-rce-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-11-26 | [Detecting Chrome CVE-2025-13223 vulnerability with Wazuh](https://wazuh.com/blog/detecting-chrome-cve-2025-13223-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-11-20 | [Detecting and responding to Funklocker ransomware with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-funklocker-ransomware-with-wazuh/) | `rules/wazuh-blog-133200-funklocker_ransomware.xml` | 10 | Already covered: 2 already in our ruleset or stock; 4 YARA integration helpers |
| 2025-11-17 | [Monitoring Snowflake data warehouse with Wazuh](https://wazuh.com/blog/monitoring-snowflake-data-warehouse-with-wazuh/) | `rules/wazuh-blog-133100-snowflake_data_warehouse.xml` | 7 | — |
| 2025-11-05 | [Improving IT hygiene using Wazuh ](https://wazuh.com/blog/improving-it-hygiene-using-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-10-22 | [Wazuh agent deployment strategies for persistence in Kubernetes](https://wazuh.com/blog/wazuh-agent-deployment-strategies-for-a-kubernetes-environment/) | — | 0 | No Wazuh rules in the article. |
| 2025-10-14 | [Detecting Maranhão Stealer with Wazuh](https://wazuh.com/blog/detecting-maranhao-stealer-with-wazuh/) | `rules/wazuh-blog-133000-maranhao_stealer.xml` | 7 | — |
| 2025-10-07 | [Detecting Gunra Ransomware with Wazuh Alerts](https://wazuh.com/blog/detecting-gunra-ransomware-with-wazuh/) | `rules/wazuh-blog-132900-gunra_ransomware.xml` | 5 | Already covered: 2 already in our ruleset or stock |
| 2025-09-30 | [Security Observability on Linux with Wazuh and Tetragon Insights](https://wazuh.com/blog/security-observability-on-linux-with-wazuh-and-tetragon/) | — | 0 | Already covered. Tetragon is already monitored by 700000-tetragon.xml (JSON ingestion), which covers process execution, exit and kernel probe events. |
| 2025-09-23 | [Detecting Koske malware with Wazuh](https://wazuh.com/blog/detecting-koske-malware-with-wazuh/) | `rules/wazuh-blog-132800-koske.xml` | 6 | Already covered: 11 Sysmon for Linux base rules (114131 file); 1 known-hash rule (hashes added to malicious-ioc list, stock rule 99901) |
| 2025-09-16 | [Network security monitoring with Wazuh and Zeek](https://wazuh.com/blog/network-security-monitoring-with-wazuh-and-zeek/) | `rules/wazuh-blog-132700-zeek.xml` | 8 | — |
| 2025-09-03 | [Integrating Admin By Request (ABR) with Wazuh](https://wazuh.com/blog/integrating-admin-by-request-abr-with-wazuh/) | `rules/wazuh-blog-132600-admin_by_request_abr.xml` | 6 | — |
| 2025-08-26 | [Detecting defense evasion techniques with Wazuh](https://wazuh.com/blog/detecting-defense-evasion-techniques-with-wazuh/) | `rules/wazuh-blog-132500-defense_evasion.xml` | 3 | — |
| 2025-08-19 | [Integrating ServiceNow with Wazuh](https://wazuh.com/blog/integrating-servicenow-with-wazuh/) | — | 0 | Already covered. The only rule is identical to stock rule 60122. |
| 2025-08-12 | [Measuring Wazuh performance and operational efficiency](https://wazuh.com/blog/measuring-wazuh-performance-and-operational-efficiency/) | — | 0 | No Wazuh rules in the article. |
| 2025-08-06 | [Detecting LodaRAT malware with Wazuh](https://wazuh.com/blog/detecting-lodarat-malware-with-wazuh/) | `rules/wazuh-blog-132400-lodarat.xml` | 2 | Already covered: 5 already in our ruleset or stock |
| 2025-07-30 | [Monitoring MariaDB server with Wazuh](https://wazuh.com/blog/monitoring-mariadb-server-with-wazuh/) | `rules/wazuh-blog-132300-mariadb_server.xml` | 15 | — |
| 2025-07-24 | [Integrating Dependency-Track with  Wazuh](https://wazuh.com/blog/integrating-dependency-track-with-wazuh/) | `rules/wazuh-blog-132200-dependency_track.xml` | 6 | — |
| 2025-07-17 | [Detecting Auto-color malware with Wazuh](https://wazuh.com/blog/detecting-auto-color-malware-with-wazuh/) | `rules/wazuh-blog-132100-auto_color.xml` | 5 | Already covered: 1 known-hash rule (hashes added to malicious-ioc list, stock rule 99901) |
| 2025-07-11 | [Wazuh ruleset as code (RaC)](https://wazuh.com/blog/wazuh-ruleset-as-code-rac/) | — | 0 | No Wazuh rules in the article. |
| 2025-07-03 | [Integrating ESET PROTECT Hub with Wazuh](https://wazuh.com/blog/integrating-eset-protect-hub-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-07-01 | [Detecting and responding Mamona ransomware with Wazuh](https://wazuh.com/blog/detecting-and-responding-mamona-ransomware-with-wazuh/) | `rules/wazuh-blog-132000-mamona_ransomware.xml` | 2 | Already covered: 2 already in our ruleset or stock; 4 YARA integration helpers |
| 2025-06-26 | [Detecting DOGE Big Balls ransomware with Wazuh](https://wazuh.com/blog/detecting-doge-big-balls-ransomware-with-wazuh/) | `rules/wazuh-blog-131900-doge_big_balls_ransomware.xml` | 2 | Already covered: 4 already in our ruleset or stock; 4 YARA integration helpers |
| 2025-06-24 | [Wazuh for CMMC compliance](https://wazuh.com/blog/wazuh-for-cmmc-compliance/) | `rules/wazuh-blog-131800-cmmc.xml` | 1 | — |
| 2025-06-17 | [Detecting XWorm malware with Wazuh](https://wazuh.com/blog/detecting-xworm-malware-with-wazuh/) | — | 0 | Already covered. every rule is already present |
| 2025-06-13 | [Leveraging artificial intelligence for threat hunting in Wazuh](https://wazuh.com/blog/leveraging-artificial-intelligence-for-threat-hunting-in-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-06-11 | [Addressing the CVE-2025-24016 vulnerability](https://wazuh.com/blog/addressing-the-cve-2025-24016-vulnerability/) | — | 0 | No Wazuh rules in the article. |
| 2025-06-03 | [Monitoring Hyper-V with Wazuh](https://wazuh.com/blog/monitoring-hyper-v-with-wazuh/) | `rules/wazuh-blog-131700-hyper_v.xml` | 9 | — |
| 2025-05-29 | [Enhancing Linux security with AppArmor and Wazuh](https://wazuh.com/blog/enhancing-linux-security-with-apparmor-and-wazuh/) | `rules/wazuh-blog-131600-apparmor.xml` | 3 | — |
| 2025-05-21 | [Detecting Chrome CVE-2025-4664 vulnerability with Wazuh](https://wazuh.com/blog/detecting-chrome-cve-2025-4664-vulnerability-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-05-15 | [Detecting FrigidStealer malware with Wazuh](https://wazuh.com/blog/detecting-frigidstealer-malware-with-wazuh/) | — | 0 | Already covered. All rules and decoders already present in 100025-frigidstealer_rules.xml and frigidstealer_decoders.xml. |
| 2025-05-09 | [Detecting and responding to InvisibleFerret with Wazuh](https://wazuh.com/blog/detecting-and-responding-to-invisibleferret-with-wazuh/) | `rules/wazuh-blog-131500-invisibleferret.xml` | 5 | Already covered: 1 known-hash rule (hashes added to malicious-ioc list, stock rule 99901); 2 already in our ruleset or stock |
| 2025-04-30 | [Detecting Windows persistence techniques with Wazuh](https://wazuh.com/blog/detecting-windows-persistence-techniques-with-wazuh/) | — | 0 | No Wazuh rules in the article. |
| 2025-04-24 | [Detecting Medusa ransomware with Wazuh](https://wazuh.com/blog/detecting-medusa-ransomware-with-wazuh/) | `rules/wazuh-blog-131400-medusa_ransomware.xml` | 6 | Already covered: 2 already in our ruleset or stock; 4 YARA integration helpers |
| 2025-04-16 | [Monitoring Rapid SCADA with Wazuh](https://wazuh.com/blog/monitoring-rapid-scada-with-wazuh/) | `rules/wazuh-blog-131300-rapid_scada.xml` | 16 | — |
| 2025-04-10 | [Detecting Impacket with Wazuh](https://wazuh.com/blog/detecting-impacket-with-wazuh/) | — | 0 | Already covered. Both rules already present in 110010-impacket.xml. |
| 2025-04-03 | [Detecting and removing Sosano backdoor malware with Wazuh](https://wazuh.com/blog/detecting-and-removing-sosano-backdoor-malware-with-wazuh/) | — | 0 | Already covered. every rule is already present |
| 2025-03-25 | [Cloud native security with Wazuh and Falco](https://wazuh.com/blog/cloud-native-security-with-wazuh-and-falco/) | `rules/wazuh-blog-131200-falco.xml` | 8 | — |
| 2025-03-13 | [Detecting data exfiltration using Living Off the Land tools with Wazuh](https://wazuh.com/blog/detecting-data-exfiltration-using-living-off-the-land-tools-with-wazuh/) | `rules/wazuh-blog-131100-lotl_data_exfiltration.xml` | 4 | — |
| 2025-03-06 | [Detecting Peaklight malware with Wazuh](https://wazuh.com/blog/detecting-peaklight-malware-with-wazuh/) | `rules/wazuh-blog-131000-peaklight.xml` | 5 | Already covered: 2 already in our ruleset or stock; 4 YARA integration helpers |
| 2025-02-28 | [Container image security with Wazuh and Trivy](https://wazuh.com/blog/container-image-security-with-wazuh-and-trivy/) | `rules/wazuh-blog-130900-trivy_container_images.xml` | 6 | — |
| 2025-02-24 | [Detecting Lynx ransomware with Wazuh](https://wazuh.com/blog/detecting-lynx-ransomware-with-wazuh/) | `rules/wazuh-blog-130800-lynx_ransomware.xml` | 4 | Already covered: 1 known-hash rule (hashes added to malicious-ioc list, stock rule 99901) |
| 2025-02-12 | [Integrating Wazuh with the Yeti platform](https://wazuh.com/blog/integrating-wazuh-with-yeti-platform/) | `rules/wazuh-blog-130700-yeti.xml` | 1 | Already covered: 3 already in our ruleset or stock |
| 2025-02-04 | [Detecting Brain Cipher ransomware with Wazuh](https://wazuh.com/blog/detecting-brain-cipher-ransomware-with-wazuh/) | `rules/wazuh-blog-130600-brain_cipher_ransomware.xml` | 1 | Already covered: 9 already in our ruleset or stock; 4 YARA integration helpers |
| 2025-01-28 | [Detecting compromised accounts with HIBP and Wazuh](https://wazuh.com/blog/detecting-compromised-accounts-with-hibp-and-wazuh/) | `rules/wazuh-blog-130500-hibp.xml` | 1 | — |
| 2025-01-23 | [Enhancing threat intelligence with Wazuh and Criminal IP integration](https://wazuh.com/blog/enhancing-threat-intelligence-with-wazuh-and-criminal-ip-integration/) | `rules/wazuh-blog-130400-criminal_ip.xml` | 16 | — |
| 2025-01-15 | [Detecting Razr ransomware with Wazuh](https://wazuh.com/blog/detecting-razr-ransomware-with-wazuh/) | `rules/wazuh-blog-130300-razr_ransomware.xml` | 3 | Already covered: 1 already in our ruleset or stock |
| 2025-01-07 | [Leveraging Claude Haiku in the Wazuh dashboard for LLM-powered insights](https://wazuh.com/blog/leveraging-claude-haiku-in-the-wazuh-dashboard-for-llm-powered-insights/) | — | 0 | No Wazuh rules in the article. |
| 2024-12-24 | [Integrating Wazuh with DefectDojo for DevSecOps](https://wazuh.com/blog/integrating-wazuh-with-defectdojo-for-devsecops/) | `rules/wazuh-blog-130200-defectdojo.xml` | 5 | — |
| 2024-12-18 | [Detecting DeerStealer malware with Wazuh](https://wazuh.com/blog/detecting-deerstealer-malware-with-wazuh/) | `rules/wazuh-blog-130100-deerstealer.xml` | 7 | — |
| 2024-12-11 | [BLX stealer detection and response using Wazuh](https://wazuh.com/blog/blx-stealer-detection-and-response-using-wazuh/) | `rules/wazuh-blog-130000-blx_stealer.xml` | 4 | Already covered: 2 already in our ruleset or stock; 4 YARA integration helpers |
| 2024-12-05 | [How Wazuh provides endpoint security without kernel-level access](https://wazuh.com/blog/how-wazuh-provides-endpoint-security-without-kernel-level-access/) | — | 0 | No Wazuh rules in the article. |
