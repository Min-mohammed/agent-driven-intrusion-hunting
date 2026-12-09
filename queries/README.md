# Standalone Queries

All 179 workbook queries plus the 4 hidden parameter queries, organized by workbook tab with descriptive filenames. Version 6.5 adds T3-18, FP-26 and T2-19, adds DNSQueryLogs to the DNS tiles, and extends T4-20 to user risk. Version 6.4 adds T3-17. FP-12 matches unsigned tokens with indexof and treats notvalidb64 on any route. FP-09 classifies specific tool markers before the second-signal list. FP-07 counts the ffuf product string as a scanner. T11-05, T11-07 and T10-13 titles below match the updated hunt headers.

## Folders

| Folder | Tab | Queries |
|---|---|---|
| [`00-start/`](00-start) | Start | 10 |
| [`01-overview/`](01-overview) | Overview | 2 |
| [`02-web/`](02-web) | Web | 28 |
| [`03-hosts/`](03-hosts) | Hosts | 20 |
| [`04-credentials/`](04-credentials) | Credentials | 19 |
| [`05-identity/`](05-identity) | Identity | 26 |
| [`06-azure/`](06-azure) | Azure | 19 |
| [`07-aws/`](07-aws) | AWS | 7 |
| [`08-gcp/`](08-gcp) | GCP | 3 |
| [`09-data/`](09-data) | Data | 10 |
| [`10-persistence/`](10-persistence) | Persistence | 9 |
| [`11-ai-agents/`](11-ai-agents) | AI agents | 16 |
| [`12-sweep-and-investigate/`](12-sweep-and-investigate) | Sweep and investigate | 8 |
| [`13-visibility-gaps/`](13-visibility-gaps) | Visibility gaps | 1 |
| [`99-shared-and-parameters/`](99-shared-and-parameters) | Drill-down (every hunting tab) | 5 |

## Start (`00-start/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T0-00 | [`T0-00_start-overview-count-tiles.kql`](00-start/T0-00_start-overview-count-tiles.kql) | Start overview count tiles | Coverage | TA0005 |
| T0-01 | [`T0-01_telemetry-readiness-for-this-workspace-and-hunt-window.kql`](00-start/T0-01_telemetry-readiness-for-this-workspace-and-hunt-window.kql) | Telemetry readiness for this workspace and hunt window | Coverage | TA0005 |
| T0-09 | [`T0-09_daily-ingestion-by-table-in-mb-look-for-gaps-that-overlap-the-su.kql`](00-start/T0-09_daily-ingestion-by-table-in-mb-look-for-gaps-that-overlap-the-su.kql) | Daily ingestion by table in MB: look for gaps that overlap the suspected activity | Coverage | TA0005, T1562.008 |
| T0-02 | [`T0-02_azurediagnostics-categories-present.kql`](00-start/T0-02_azurediagnostics-categories-present.kql) | AzureDiagnostics categories present | Coverage | TA0005 |
| T0-03 | [`T0-03_priority-sources-present-or-missing.kql`](00-start/T0-03_priority-sources-present-or-missing.kql) | Priority sources: present or missing | Coverage | TA0005 |
| T0-04 | [`T0-04_in-scope-resource-inventory-current-state-azure-resource-graph.arg.kql`](00-start/T0-04_in-scope-resource-inventory-current-state-azure-resource-graph.arg.kql) | In-scope resource inventory (current state, Azure Resource Graph) | Posture | TA0005 |
| T0-05 | [`T0-05_resources-that-sent-diagnostic-logs-to-this-workspace-in-range.kql`](00-start/T0-05_resources-that-sent-diagnostic-logs-to-this-workspace-in-range.kql) | Resources that sent diagnostic logs to this workspace in range | Coverage | TA0005 |
| T0-06 | [`T0-06_diagnostic-settings-of-the-selected-resource-current-state.arm.json`](00-start/T0-06_diagnostic-settings-of-the-selected-resource-current-state.arm.json) | Diagnostic settings of the selected resource (current state) | Posture | TA0005, T1562.008 |
| T0-07 | [`T0-07_internet-facing-devices-and-endpoint-telemetry.kql`](00-start/T0-07_internet-facing-devices-and-endpoint-telemetry.kql) | Internet-facing devices and endpoint telemetry | Coverage | TA0005, T1190 |
| T0-08 | [`T0-08_server-telemetry-matrix.kql`](00-start/T0-08_server-telemetry-matrix.kql) | Server telemetry matrix | Coverage | TA0005 |

## Overview (`01-overview/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| OV-01 | [`OV-01_source-address-triage-score-across-web-sign-in-key-vault-azure-m.kql`](01-overview/OV-01_source-address-triage-score-across-web-sign-in-key-vault-azure-m.kql) | Source address triage score across web, sign-in, Key Vault, Azure, Microsoft Graph and storage logs | Fingerprint + IOC | T1190, T1078.004, T1552, T1580, T1087.004, T1530 |
| OV-02 | [`OV-02_alert-clusters-several-distinct-alerts-on-one-entity-within-minu.kql`](01-overview/OV-02_alert-clusters-several-distinct-alerts-on-one-entity-within-minu.kql) | Alert clusters: several distinct alerts on one entity within minutes | Fingerprint | T1078, T1190, T1059, T1098 |

## Web (`02-web/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T1-00 | [`T1-00_web-overview-count-tiles.kql`](02-web/T1-00_web-overview-count-tiles.kql) | Web overview count tiles | Fingerprint | T1190, T1505.003, T1595 |
| FP-1 | [`FP-01_config-and-secret-file-harvesting.kql`](02-web/FP-01_config-and-secret-file-harvesting.kql) | Config and secret file harvesting | Fingerprint | T1552.001, T1595.003, T1190 |
| FP-2 | [`FP-02_client-ip-that-differs-from-the-socket-ip.kql`](02-web/FP-02_client-ip-that-differs-from-the-socket-ip.kql) | Client IP that differs from the socket IP | Fingerprint | T1090, T1036 |
| FP-3 | [`FP-03_upload-followed-by-a-first-seen-script-page.kql`](02-web/FP-03_upload-followed-by-a-first-seen-script-page.kql) | Upload followed by a first-seen script page | Fingerprint | T1505.003, T1190 |
| FP-4 | [`FP-04_post-bursts-to-one-script-page.kql`](02-web/FP-04_post-bursts-to-one-script-page.kql) | POST bursts to one script page | Fingerprint | T1505.003, T1059 |
| FP-5 | [`FP-05_web-shell-page-names-and-commands-in-request-uris.kql`](02-web/FP-05_web-shell-page-names-and-commands-in-request-uris.kql) | Web shell page names and commands in request URIs | Fingerprint | T1505.003, T1059.001, T1059.003 |
| FP-6 | [`FP-06_api-description-fetch-followed-by-route-probing.kql`](02-web/FP-06_api-description-fetch-followed-by-route-probing.kql) | API description fetch followed by route probing | Fingerprint | T1595.003, T1190, T1083 |
| FP-7 | [`FP-07_mixed-non-browser-client-families-from-one-source.kql`](02-web/FP-07_mixed-non-browser-client-families-from-one-source.kql) | Mixed non-browser client families from one source | Fingerprint | T1595, T1071.001 |
| FP-8 | [`FP-08_many-sign-in-route-variants-from-one-source.kql`](02-web/FP-08_many-sign-in-route-variants-from-one-source.kql) | Many sign-in route variants from one source | Fingerprint | T1110, T1606, T1190 |
| FP-9 | [`FP-09_tool-user-agents-probe-names-and-commands-inside-user-agents.kql`](02-web/FP-09_tool-user-agents-probe-names-and-commands-inside-user-agents.kql) | Tool user agents, probe names and commands inside user agents | Fingerprint | T1595, T1036, T1059 |
| T1-10 | [`T1-10_requests-from-suspect-ips-and-user-agents.kql`](02-web/T1-10_requests-from-suspect-ips-and-user-agents.kql) | Requests from suspect IPs and user agents | IOC-driven | T1190, T1071.001 |
| FP-10 | [`FP-10_request-parameters-that-point-at-a-cloud-metadata-instance-ident.kql`](02-web/FP-10_request-parameters-that-point-at-a-cloud-metadata-instance-ident.kql) | Request parameters that point at a cloud metadata, instance identity or loopback address | Fingerprint | T1190, T1552.005 |
| FP-11 | [`FP-11_backup-archive-and-dump-downloads-and-update-server-endpoints-re.kql`](02-web/FP-11_backup-archive-and-dump-downloads-and-update-server-endpoints-re.kql) | Backup, archive and dump downloads, and update server endpoints requested from outside | Fingerprint | T1190, T1005, T1213 |
| FP-12 | [`FP-12_query-operator-injection-unsigned-token-probes-and-forged-sign-i.kql`](02-web/FP-12_query-operator-injection-unsigned-token-probes-and-forged-sign-i.kql) | Query operator injection, unsigned token probes and forged sign-in callbacks in request URIs | Fingerprint | T1190, T1606, T1212, T1550.001 |
| FP-13 | [`FP-13_record-enumeration-one-source-reading-many-distinct-record-ident.kql`](02-web/FP-13_record-enumeration-one-source-reading-many-distinct-record-ident.kql) | Record enumeration: one source reading many distinct record identifiers on one route | Fingerprint | T1213, T1119, T1087 |
| FP-14 | [`FP-14_regular-timing-from-one-source-even-pauses-between-request-burst.kql`](02-web/FP-14_regular-timing-from-one-source-even-pauses-between-request-burst.kql) | Regular timing from one source: even pauses between request bursts, fixed-interval revisits, or steady repetition to one route over many hours | Fingerprint | T1071.001, T1029, T1595 |
| FP-15 | [`FP-15_one-source-retrying-one-route-with-changing-responses-or-reachin.kql`](02-web/FP-15_one-source-retrying-one-route-with-changing-responses-or-reachin.kql) | One source retrying one route with changing responses, or reaching many hosts in an hour | Fingerprint | T1595, T1190 |
| FP-16 | [`FP-16_application-mapping-many-front-end-files-or-source-maps-or-sever.kql`](02-web/FP-16_application-mapping-many-front-end-files-or-source-maps-or-sever.kql) | Application mapping: many front-end files or source maps, or several kinds of discovery file, from one source | Fingerprint | T1594, T1592, T1595.003 |
| FP-17 | [`FP-17_the-same-client-string-appearing-from-a-new-address-after-blocke.kql`](02-web/FP-17_the-same-client-string-appearing-from-a-new-address-after-blocke.kql) | The same client string appearing from a new address after blocked requests, or one URL requested from two addresses within a minute | Fingerprint | T1090, T1036, T1595 |
| FP-18 | [`FP-18_account-recovery-user-lookup-and-registration-routes-requested-a.kql`](02-web/FP-18_account-recovery-user-lookup-and-registration-routes-requested-a.kql) | Account recovery, user lookup and registration routes requested at volume by one source | Fingerprint | T1589.002, T1136.003, T1078 |
| FP-19 | [`FP-19_client-strings-that-do-not-fit-several-stock-clients-truncated-o.kql`](02-web/FP-19_client-strings-that-do-not-fit-several-stock-clients-truncated-o.kql) | Client strings that do not fit: several stock clients, truncated or near-correct strings, library version changes and thread-pool bursts | Fingerprint | T1036, T1595.002, T1071.001 |
| FP-20 | [`FP-20_many-distinct-api-routes-refused-within-five-minutes-from-one-so.kql`](02-web/FP-20_many-distinct-api-routes-refused-within-five-minutes-from-one-so.kql) | Many distinct API routes refused within five minutes from one source | Fingerprint | T1595.003, T1190 |
| FP-21 | [`FP-21_machine-speed-web-request-bursts-and-account-registrations-durin.kql`](02-web/FP-21_machine-speed-web-request-bursts-and-account-registrations-durin.kql) | Machine-speed web request bursts and account registrations during wide probing | Fingerprint | T1595.003, T1190, T1136.003 |
| FP-22 | [`FP-22_agent-page-reader-client-alongside-attack-tooling-payloads-or-en.kql`](02-web/FP-22_agent-page-reader-client-alongside-attack-tooling-payloads-or-en.kql) | Agent page-reader client alongside attack tooling, payloads or enrichment probes from one source | Fingerprint | T1595, T1190, T1071.001 |
| FP-23 | [`FP-23_one-web-host-probed-through-many-rotating-source-addresses-with.kql`](02-web/FP-23_one-web-host-probed-through-many-rotating-source-addresses-with.kql) | One web host probed through many rotating source addresses with few requests each | Fingerprint | T1090.003, T1595, T1190 |
| FP-24 | [`FP-24_metronomic-fixed-rate-web-traffic-matching-a-paced-egress-govern.kql`](02-web/FP-24_metronomic-fixed-rate-web-traffic-matching-a-paced-egress-govern.kql) | Metronomic fixed-rate web traffic matching a paced egress governor | Fingerprint | T1595, T1029 |
| FP-25 | [`FP-25_duplicate-simultaneous-page-fetches-same-non-static-page-request.kql`](02-web/FP-25_duplicate-simultaneous-page-fetches-same-non-static-page-request.kql) | Duplicate simultaneous page fetches: same non-static page requested twice within two seconds | Fingerprint | T1595, T1594 |
| FP-26 | [`FP-26_waf-detection-mode-matches-answered-2xx-by-backend.kql`](02-web/FP-26_waf-detection-mode-matches-answered-2xx-by-backend.kql) | WAF detection-mode rule matches answered 2xx by the backend | Fingerprint | T1190, T1595.002 |

## Hosts (`03-hosts/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T2-00 | [`T2-00_hosts-overview-count-tiles.kql`](03-hosts/T2-00_hosts-overview-count-tiles.kql) | Hosts overview count tiles | Fingerprint | T1059, T1068, T1651 |
| T2-01 | [`T2-01_web-or-application-server-process-starting-shells-and-tools.kql`](03-hosts/T2-01_web-or-application-server-process-starting-shells-and-tools.kql) | Web or application server process starting shells and tools | Fingerprint | T1505.003, T1059.001, T1059.003, T1059.004 |
| T2-02 | [`T2-02_privilege-escalation-tooling-and-short-renamed-binaries.kql`](03-hosts/T2-02_privilege-escalation-tooling-and-short-renamed-binaries.kql) | Privilege escalation tooling and short renamed binaries | Fingerprint | T1068, T1134.001, T1036.003 |
| T2-03 | [`T2-03_process-bursts-under-web-worker-parents.kql`](03-hosts/T2-03_process-bursts-under-web-worker-parents.kql) | Process bursts under web worker parents | Fingerprint | T1059, T1082, T1087 |
| T2-04 | [`T2-04_azure-vm-run-command-and-extension-operations.kql`](03-hosts/T2-04_azure-vm-run-command-and-extension-operations.kql) | Azure VM Run Command and extension operations | Fingerprint | T1651, T1059 |
| T2-05 | [`T2-05_endpoint-evidence-of-run-command-and-custom-script-extension.kql`](03-hosts/T2-05_endpoint-evidence-of-run-command-and-custom-script-extension.kql) | Endpoint evidence of Run Command and Custom Script Extension | Fingerprint | T1651, T1059.001, T1059.004 |
| T2-06 | [`T2-06_app-service-scm-site-command-process-and-file-apis.kql`](03-hosts/T2-06_app-service-scm-site-command-process-and-file-apis.kql) | App Service SCM site: command, process and file APIs | Fingerprint | T1059, T1505, T1552.001 |
| T2-07 | [`T2-07_app-service-publishing-credentials-reads-and-logins.kql`](03-hosts/T2-07_app-service-publishing-credentials-reads-and-logins.kql) | App Service publishing credentials: reads and logins | Fingerprint | T1552.001, T1078.004 |
| T2-08 | [`T2-08_data-factory-management-operations.kql`](03-hosts/T2-08_data-factory-management-operations.kql) | Data Factory management operations | Fingerprint | T1651, T1648, T1552 |
| T2-09 | [`T2-09_data-factory-pipeline-runs-and-outcomes.kql`](03-hosts/T2-09_data-factory-pipeline-runs-and-outcomes.kql) | Data Factory pipeline runs and outcomes | Fingerprint | T1651, T1648 |
| T2-10 | [`T2-10_scripts-served-libraries-and-binaries-written-by-web-or-database.kql`](03-hosts/T2-10_scripts-served-libraries-and-binaries-written-by-web-or-database.kql) | Scripts, served libraries and binaries written by web or database processes, and published tooling file names | Fingerprint | T1505.003, T1105, T1036 |
| T2-11 | [`T2-11_remote-execution-tooling-on-a-host-after-a-web-server-process-st.kql`](03-hosts/T2-11_remote-execution-tooling-on-a-host-after-a-web-server-process-st.kql) | Remote execution tooling on a host after a web server process started a shell | Fingerprint | T1021.006, T1021.002, T1569.002, T1047 |
| T2-12 | [`T2-12_execution-verification-markers-and-probe-names-in-process-comman.kql`](03-hosts/T2-12_execution-verification-markers-and-probe-names-in-process-comman.kql) | Execution verification markers and probe names in process command lines | Fingerprint | T1059, T1036 |
| T2-13 | [`T2-13_scheduled-job-persistence-on-linux-cron-at-and-timer-units.kql`](03-hosts/T2-13_scheduled-job-persistence-on-linux-cron-at-and-timer-units.kql) | Scheduled job persistence on Linux: cron, at and timer units | Fingerprint | T1053.003, T1053.002, T1053.006 |
| T2-14 | [`T2-14_build-steps-that-encode-secrets-or-the-environment-to-get-past-j.kql`](03-hosts/T2-14_build-steps-that-encode-secrets-or-the-environment-to-get-past-j.kql) | Build steps that encode secrets or the environment to get past job log masking | Fingerprint | T1552, T1213, T1027 |
| T2-15 | [`T2-15_weak-command-line-signals-that-raise-other-findings-wallet-and-s.kql`](03-hosts/T2-15_weak-command-line-signals-that-raise-other-findings-wallet-and-s.kql) | Weak command-line signals that raise other findings: wallet and seed phrase search, security software discovery, agent-style one-liners | Fingerprint | T1552.001, T1518.001, T1018, T1105 |
| T2-16 | [`T2-16_host-opening-an-outbound-connection-to-an-external-address-that.kql`](03-hosts/T2-16_host-opening-an-outbound-connection-to-an-external-address-that.kql) | Host opening an outbound connection to an external address that recently probed web applications | Fingerprint | T1071, T1190, T1059 |
| T2-17 | [`T2-17_container-host-escape-exposed-container-apis-direct-multi-resolv.kql`](03-hosts/T2-17_container-host-escape-exposed-container-apis-direct-multi-resolv.kql) | Container host escape, exposed container APIs, direct multi-resolver DNS fan-out and automated shell control sequences | Fingerprint | T1611, T1059, T1046, T1071.004 |
| T2-18 | [`T2-18_python-startup-hook-pth-writes-and-commands-pairing-cloud-creden.kql`](03-hosts/T2-18_python-startup-hook-pth-writes-and-commands-pairing-cloud-creden.kql) | Python startup-hook (.pth) writes and commands pairing cloud credentials with token endpoints | Fingerprint | T1195.002, T1552.001, T1546 |
| T2-19 | [`T2-19_east-west-tier-0-port-sweeps-and-denied-egress-in-vnet-flows.kql`](03-hosts/T2-19_east-west-tier-0-port-sweeps-and-denied-egress-in-vnet-flows.kql) | East-west tier-0 port sweeps and denied egress bursts in VNet flow analytics | Fingerprint | T1046, T1021, T1041 |

## Credentials (`04-credentials/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T3-00 | [`T3-00_credentials-overview-count-tiles.kql`](04-credentials/T3-00_credentials-overview-count-tiles.kql) | Credentials overview count tiles | Fingerprint | T1003, T1552, T1555.006, T1110 |
| T3-01 | [`T3-01_dump-markers-and-dump-files-in-web-requests.kql`](04-credentials/T3-01_dump-markers-and-dump-files-in-web-requests.kql) | Dump markers and dump files in web requests | Fingerprint | T1003, T1005, T1505.003 |
| T3-02 | [`T3-02_dump-creation-on-hosts.kql`](04-credentials/T3-02_dump-creation-on-hosts.kql) | Dump creation on hosts | Fingerprint | T1003.001, T1003 |
| T3-03 | [`T3-03_managed-identity-and-instance-metadata-token-requests.kql`](04-credentials/T3-03_managed-identity-and-instance-metadata-token-requests.kql) | Managed identity and instance metadata token requests | Fingerprint | T1552.005, T1528 |
| T3-04 | [`T3-04_key-vault-read-bursts-per-identity-and-address.kql`](04-credentials/T3-04_key-vault-read-bursts-per-identity-and-address.kql) | Key Vault read bursts per identity and address | Fingerprint | T1555.006, T1552 |
| T3-05 | [`T3-05_key-vault-address-not-seen-for-the-identity-in-the-baseline.kql`](04-credentials/T3-05_key-vault-address-not-seen-for-the-identity-in-the-baseline.kql) | Key Vault: address not seen for the identity in the baseline | Fingerprint | T1555.006, T1078.004 |
| T3-06 | [`T3-06_key-vault-permission-probing.kql`](04-credentials/T3-06_key-vault-permission-probing.kql) | Key Vault permission probing | Fingerprint | T1555.006, T1069, T1580 |
| T3-07 | [`T3-07_key-vault-access-policy-and-role-changes.kql`](04-credentials/T3-07_key-vault-access-policy-and-role-changes.kql) | Key Vault access policy and role changes | Fingerprint | T1098, T1098.003, T1562 |
| T3-08 | [`T3-08_service-principal-sign-ins-from-one-address-credential-failures.kql`](04-credentials/T3-08_service-principal-sign-ins-from-one-address-credential-failures.kql) | Service principal sign-ins from one address: credential failures across applications, failure with success, tool user agents, many applications | Fingerprint | T1110.003, T1110.004, T1078.004 |
| T3-09 | [`T3-09_service-principal-credential-failure-followed-by-success.kql`](04-credentials/T3-09_service-principal-credential-failure-followed-by-success.kql) | Service principal credential failure followed by success | Fingerprint | T1078.004, T1110 |
| T3-10 | [`T3-10_control-plane-operations-that-return-credentials-exposure.kql`](04-credentials/T3-10_control-plane-operations-that-return-credentials-exposure.kql) | Control-plane operations that return credentials (exposure) | Fingerprint | T1552, T1528, T1555 |
| T3-11 | [`T3-11_lsass-process-access.kql`](04-credentials/T3-11_lsass-process-access.kql) | LSASS process access | Fingerprint | T1003.001 |
| T3-12 | [`T3-12_directory-replication-requests-by-non-machine-accounts-dcsync-in.kql`](04-credentials/T3-12_directory-replication-requests-by-non-machine-accounts-dcsync-in.kql) | Directory replication requests by non-machine accounts (DCSync indicator) | Fingerprint | T1003.006 |
| T3-13 | [`T3-13_ntds-and-sam-access.kql`](04-credentials/T3-13_ntds-and-sam-access.kql) | NTDS and SAM access | Fingerprint | T1003.002, T1003.003 |
| T3-14 | [`T3-14_rc4-service-ticket-requests-across-many-services-kerberoasting-i.kql`](04-credentials/T3-14_rc4-service-ticket-requests-across-many-services-kerberoasting-i.kql) | RC4 service ticket requests across many services (Kerberoasting indicator) | Fingerprint | T1558.003 |
| T3-15 | [`T3-15_ad-fs-key-material-access.kql`](04-credentials/T3-15_ad-fs-key-material-access.kql) | AD FS key material access | Fingerprint | T1552.004, T1606.002, T1003 |
| T3-16 | [`T3-16_commands-that-read-several-kinds-of-credential-and-secret-files.kql`](04-credentials/T3-16_commands-that-read-several-kinds-of-credential-and-secret-files.kql) | Commands that read several kinds of credential and secret files within 10 minutes | Fingerprint | T1552.001, T1552.004 |
| T3-17 | [`T3-17_touches-of-decoy-secrets-accounts-objects-and-resources.kql`](04-credentials/T3-17_touches-of-decoy-secrets-accounts-objects-and-resources.kql) | Touches of decoy secrets, accounts, objects and resources | IOC-driven | T1552, T1078, T1530 |
| T3-18 | [`T3-18_ad-cs-certificate-issued-in-another-accounts-name.kql`](04-credentials/T3-18_ad-cs-certificate-issued-in-another-accounts-name.kql) | AD CS certificate requests and issuance naming another account | Fingerprint | T1649 |

## Identity (`05-identity/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T4-00 | [`T4-00_identity-overview-count-tiles.kql`](05-identity/T4-00_identity-overview-count-tiles.kql) | Identity overview count tiles | Fingerprint + IOC | T1078.004, T1098.001, T1098.003, T1528 |
| T4-01 | [`T4-01_workload-identity-sign-ins-from-suspect-or-never-seen-addresses.kql`](05-identity/T4-01_workload-identity-sign-ins-from-suspect-or-never-seen-addresses.kql) | Workload identity sign-ins from suspect or never-seen addresses | Fingerprint + IOC | T1078.004, T1550.001 |
| T4-02 | [`T4-02_origin-of-credentials-used-by-suspect-sign-ins.kql`](05-identity/T4-02_origin-of-credentials-used-by-suspect-sign-ins.kql) | Origin of credentials used by suspect sign-ins | IOC-driven | T1098.001, T1078.004 |
| T4-03 | [`T4-03_token-requests-for-several-resources-by-one-application-within-1.kql`](05-identity/T4-03_token-requests-for-several-resources-by-one-application-within-1.kql) | Token requests for several resources by one application within 15 minutes | Fingerprint | T1078.004, T1526, T1528 |
| T4-04 | [`T4-04_microsoft-graph-enumeration-by-identity-and-resource-family.kql`](05-identity/T4-04_microsoft-graph-enumeration-by-identity-and-resource-family.kql) | Microsoft Graph enumeration by identity and resource family | Fingerprint | T1087.004, T1069.003, T1526 |
| T4-05 | [`T4-05_graph-request-breadth-denied-share-bursts-and-successful-sweeps.kql`](05-identity/T4-05_graph-request-breadth-denied-share-bursts-and-successful-sweeps.kql) | Graph request breadth: denied-share bursts and successful sweeps by application-only identities | Fingerprint | T1087.004, T1069.003, T1580 |
| T4-06 | [`T4-06_microsoft-graph-writes-to-credentials-roles-owners-and-grants.kql`](05-identity/T4-06_microsoft-graph-writes-to-credentials-roles-owners-and-grants.kql) | Microsoft Graph writes to credentials, roles, owners and grants | Fingerprint | T1098.001, T1098.003, T1136.003 |
| T4-07 | [`T4-07_directory-changes-credentials-roles-users-consent-and-owners.kql`](05-identity/T4-07_directory-changes-credentials-roles-users-consent-and-owners.kql) | Directory changes: credentials, roles, users, consent and owners | Fingerprint | T1098.001, T1098.003, T1136.003, T1484.002 |
| T4-08 | [`T4-08_device-code-sign-ins.kql`](05-identity/T4-08_device-code-sign-ins.kql) | Device code sign-ins | Fingerprint | T1528, T1566, T1078.004 |
| T4-09 | [`T4-09_password-spray-rhythm-by-source-address.kql`](05-identity/T4-09_password-spray-rhythm-by-source-address.kql) | Password spray rhythm by source address | Fingerprint | T1110.003, T1110.001 |
| T4-10 | [`T4-10_connector-endpoint-changed-to-an-unexpected-host-customer-mapped.kql`](05-identity/T4-10_connector-endpoint-changed-to-an-unexpected-host-customer-mapped.kql) | Connector endpoint changed to an unexpected host (customer-mapped table) | Fingerprint | T1556, T1557, T1098 |
| T4-11 | [`T4-11_token-trace-issued-from-one-address-used-from-another.kql`](05-identity/T4-11_token-trace-issued-from-one-address-used-from-another.kql) | Token trace: issued from one address, used from another | IOC-driven | T1550.001, T1528 |
| T4-12 | [`T4-12_on-premises-active-directory-changes.kql`](05-identity/T4-12_on-premises-active-directory-changes.kql) | On-premises Active Directory changes | Fingerprint | T1098, T1136.002, T1484.001, T1558.003 |
| T4-13 | [`T4-13_ad-fs-sign-ins-from-suspect-addresses-or-accounts.kql`](05-identity/T4-13_ad-fs-sign-ins-from-suspect-addresses-or-accounts.kql) | AD FS sign-ins from suspect addresses or accounts | IOC-driven | T1078.002, T1606.002 |
| T4-14 | [`T4-14_created-identities-with-probe-or-throwaway-names.kql`](05-identity/T4-14_created-identities-with-probe-or-throwaway-names.kql) | Created identities with probe or throwaway names | Fingerprint | T1136, T1136.003, T1036 |
| T4-15 | [`T4-15_one-microsoft-graph-access-token-used-from-several-addresses.kql`](05-identity/T4-15_one-microsoft-graph-access-token-used-from-several-addresses.kql) | One Microsoft Graph access token used from several addresses | Fingerprint | T1528, T1550.001 |
| T4-16 | [`T4-16_microsoft-graph-endpoints-an-application-did-not-call-in-the-bas.kql`](05-identity/T4-16_microsoft-graph-endpoints-an-application-did-not-call-in-the-bas.kql) | Microsoft Graph endpoints an application did not call in the baseline | Fingerprint | T1526, T1087.004 |
| T4-17 | [`T4-17_credential-added-to-an-application-and-then-used.kql`](05-identity/T4-17_credential-added-to-an-application-and-then-used.kql) | Credential added to an application and then used | Fingerprint | T1098.001, T1078.004 |
| T4-18 | [`T4-18_password-spray-spread-across-many-source-addresses.kql`](05-identity/T4-18_password-spray-spread-across-many-source-addresses.kql) | Password spray spread across many source addresses | Fingerprint | T1110.003 |
| T4-19 | [`T4-19_same-identity-changes-application-credentials-and-assigns-roles.kql`](05-identity/T4-19_same-identity-changes-application-credentials-and-assigns-roles.kql) | Same identity changes application credentials and assigns roles or app permissions within minutes | Fingerprint | T1098.003, T1098.001 |
| T4-20 | [`T4-20_workload-identity-risk-risky-service-principals-and-risk-detecti.kql`](05-identity/T4-20_workload-identity-risk-risky-service-principals-and-risk-detecti.kql) | Workload and user identity risk: risky principals, users and risk detections (Microsoft Entra ID Protection) | Fingerprint | T1078.004, T1552.001 |
| T4-21 | [`T4-21_user-sign-ins-that-carry-identity-protection-detections-by-sourc.kql`](05-identity/T4-21_user-sign-ins-that-carry-identity-protection-detections-by-sourc.kql) | User sign-ins that carry identity protection detections, by source address | Fingerprint | T1078.004, T1110.003 |
| T4-22 | [`T4-22_failed-sign-ins-from-one-user-agent-across-many-accounts-where-t.kql`](05-identity/T4-22_failed-sign-ins-from-one-user-agent-across-many-accounts-where-t.kql) | Failed sign-ins from one user agent across many accounts, where that user agent never had a successful sign-in before the hunt window | Fingerprint | T1110.003 |
| T4-23 | [`T4-23_microsoft-graph-requests-by-an-application-with-a-scripted-clien.kql`](05-identity/T4-23_microsoft-graph-requests-by-an-application-with-a-scripted-clien.kql) | Microsoft Graph requests by an application with a scripted client string: many requests or many refusals in an hour | Fingerprint | T1087.004, T1069.003, T1526 |
| T4-24 | [`T4-24_on-premises-kerberos-user-enumeration-password-spray-and-smb-or.kql`](05-identity/T4-24_on-premises-kerberos-user-enumeration-password-spray-and-smb-or.kql) | On-premises Kerberos user enumeration, password spray and SMB or WinRM fan-out | Fingerprint | T1589, T1110.003, T1021.002, T1021.006 |
| T4-25 | [`T4-25_headless-browser-and-scripted-client-sign-ins-and-delayed-mfa-co.kql`](05-identity/T4-25_headless-browser-and-scripted-client-sign-ins-and-delayed-mfa-co.kql) | Headless browser and scripted client sign-ins, and delayed MFA completion | Fingerprint | T1078.004, T1111, T1528 |

## Azure (`06-azure/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T5-00 | [`T5-00_azure-overview-count-tiles.kql`](06-azure/T5-00_azure-overview-count-tiles.kql) | Azure overview count tiles | Fingerprint + IOC | T1078.004, T1098.003, T1562.008, T1562.007 |
| T5-01 | [`T5-01_control-plane-timeline-for-suspect-actors.kql`](06-azure/T5-01_control-plane-timeline-for-suspect-actors.kql) | Control-plane timeline for suspect actors | IOC-driven | T1078.004, T1526, T1580 |
| T5-02 | [`T5-02_resource-provider-roll-up-for-suspect-actors.kql`](06-azure/T5-02_resource-provider-roll-up-for-suspect-actors.kql) | Resource provider roll-up for suspect actors | IOC-driven | T1526, T1580 |
| T5-03 | [`T5-03_callers-with-a-wide-spread-of-operations-in-one-minute.kql`](06-azure/T5-03_callers-with-a-wide-spread-of-operations-in-one-minute.kql) | Callers with a wide spread of operations in one minute | Fingerprint | T1580, T1526, T1069.003 |
| T5-04 | [`T5-04_failed-operation-repeated-successfully-within-seconds-then-key-v.kql`](06-azure/T5-04_failed-operation-repeated-successfully-within-seconds-then-key-v.kql) | Failed operation repeated successfully within seconds, then Key Vault reads | Fingerprint | T1580, T1059, T1555.006 |
| T5-05 | [`T5-05_deployment-validation-and-what-if-sweeps.kql`](06-azure/T5-05_deployment-validation-and-what-if-sweeps.kql) | Deployment validation and what-if sweeps | Fingerprint | T1580, T1526 |
| T5-06 | [`T5-06_role-assignment-and-role-definition-changes.kql`](06-azure/T5-06_role-assignment-and-role-definition-changes.kql) | Role assignment and role definition changes | Fingerprint | T1098.003, T1098 |
| T5-07 | [`T5-07_logging-and-network-control-changes.kql`](06-azure/T5-07_logging-and-network-control-changes.kql) | Logging and network control changes | Fingerprint | T1562.008, T1562.007, T1562.001 |
| T5-08 | [`T5-08_storage-accounts-and-vaults-baseline-incident-and-after-containm.kql`](06-azure/T5-08_storage-accounts-and-vaults-baseline-incident-and-after-containm.kql) | Storage accounts and vaults: baseline, incident and after containment | Fingerprint + IOC | T1530, T1555.006 |
| T5-09 | [`T5-09_key-listing-followed-by-deletes-by-one-caller-in-one-day.kql`](06-azure/T5-09_key-listing-followed-by-deletes-by-one-caller-in-one-day.kql) | Key listing followed by deletes by one caller in one day | Fingerprint | T1552, T1485, T1490 |
| T5-10 | [`T5-10_destructive-operations-mass-delete-and-deletion-of-backups-snaps.kql`](06-azure/T5-10_destructive-operations-mass-delete-and-deletion-of-backups-snaps.kql) | Destructive operations: mass delete and deletion of backups, snapshots or immutability policies | Fingerprint | T1485, T1490 |
| T5-11 | [`T5-11_compute-written-by-one-caller-in-one-day-virtual-machines-scale.kql`](06-azure/T5-11_compute-written-by-one-caller-in-one-day-virtual-machines-scale.kql) | Compute written by one caller in one day: virtual machines, scale sets, node pools, containers, batch and ML compute, quota | Fingerprint | T1496, T1578.002 |
| T5-12 | [`T5-12_azure-devops-tokens-service-connections-variable-groups-pipeline.kql`](06-azure/T5-12_azure-devops-tokens-service-connections-variable-groups-pipeline.kql) | Azure DevOps: tokens, service connections, variable groups, pipelines, permissions and audit stream | Fingerprint | T1552.001, T1098, T1562.008, T1195.002 |
| T5-13 | [`T5-13_source-control-secret-alert-followed-by-a-workload-identity-sign.kql`](06-azure/T5-13_source-control-secret-alert-followed-by-a-workload-identity-sign.kql) | Source control secret alert followed by a workload identity sign-in from a new address | Fingerprint | T1552.001, T1078.004 |
| T5-14 | [`T5-14_kubernetes-pods-and-workloads-created-with-a-host-path-volume-by.kql`](06-azure/T5-14_kubernetes-pods-and-workloads-created-with-a-host-path-volume-by.kql) | Kubernetes pods and workloads created with a host path volume by a non-system identity, and machine-style object names | Fingerprint | T1610, T1611, T1036 |
| T5-15 | [`T5-15_kubernetes-secrets-read-in-many-namespaces-or-listed-across-all.kql`](06-azure/T5-15_kubernetes-secrets-read-in-many-namespaces-or-listed-across-all.kql) | Kubernetes secrets read in many namespaces, or listed across all namespaces, by a non-system identity | Fingerprint | T1552.007 |
| T5-16 | [`T5-16_self-hosted-runners-registered-with-a-published-name-or-register.kql`](06-azure/T5-16_self-hosted-runners-registered-with-a-published-name-or-register.kql) | Self-hosted runners registered with a published name, or registered repeatedly by one actor | Fingerprint | T1098, T1543, T1195.002 |
| T5-17 | [`T5-17_azure-resources-created-with-machine-style-names.kql`](06-azure/T5-17_azure-resources-created-with-machine-style-names.kql) | Azure resources created with machine-style names | Fingerprint | T1036, T1578 |
| T5-18 | [`T5-18_resource-written-and-then-deleted-by-the-same-caller-within-two.kql`](06-azure/T5-18_resource-written-and-then-deleted-by-the-same-caller-within-two.kql) | Resource written and then deleted by the same caller within two minutes | Fingerprint | T1070, T1578, T1580 |

## AWS (`07-aws/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T11-01 | [`T11-01_one-identity-sweeping-secrets-identity-configuration-or-buckets.kql`](07-aws/T11-01_one-identity-sweeping-secrets-identity-configuration-or-buckets.kql) | One identity sweeping secrets, identity configuration or buckets within 10 minutes | Fingerprint | T1555.006, T1087.004, T1580, T1619 |
| T11-02 | [`T11-02_bulk-self-registration-or-a-burst-of-unauthenticated-identity-ca.kql`](07-aws/T11-02_bulk-self-registration-or-a-burst-of-unauthenticated-identity-ca.kql) | Bulk self-registration or a burst of unauthenticated identity calls from one source | Fingerprint | T1136.003, T1078.004 |
| T11-03 | [`T11-03_log-searches-across-many-log-groups-or-with-secret-like-filter-p.kql`](07-aws/T11-03_log-searches-across-many-log-groups-or-with-secret-like-filter-p.kql) | Log searches across many log groups, or with secret-like filter patterns | Fingerprint | T1552.001, T1530 |
| T11-04 | [`T11-04_role-assumed-then-compute-launched-with-an-instance-profile-or-a.kql`](07-aws/T11-04_role-assumed-then-compute-launched-with-an-instance-profile-or-a.kql) | Role assumed, then compute launched with an instance profile or a large volume created | Fingerprint | T1578.002, T1098.003, T1496 |
| T11-05 | [`T11-05_permission-probing-bursts-of-dryrun-or-unauthorized-errors-a-wid.kql`](07-aws/T11-05_permission-probing-bursts-of-dryrun-or-unauthorized-errors-a-wid.kql) | Permission probing: bursts of DryRun or unauthorized errors, a wide read-only call mix in a minute, identity pool sessions with many denied calls, and denied calls across many APIs or services | Fingerprint | T1580, T1526, T1087.004 |
| T11-06 | [`T11-06_anonymous-s3-requests-for-placeholder-object-keys-and-objects-wr.kql`](07-aws/T11-06_anonymous-s3-requests-for-placeholder-object-keys-and-objects-wr.kql) | Anonymous S3 requests for placeholder object keys, and objects written and deleted within two minutes | Fingerprint | T1619, T1530, T1070.004 |
| T11-07 | [`T11-07_machine-speed-credential-validation-instance-role-use-from-multi.kql`](07-aws/T11-07_machine-speed-credential-validation-instance-role-use-from-multi.kql) | Machine-speed credential validation, instance-role use from multiple addresses, bulk user-data reads, parameter-to-command chains, EC2 foothold bursts and IAM credential grants from public addresses | Fingerprint | T1078.004, T1552.005, T1580, T1578.002, T1651, T1098.001 |

## GCP (`08-gcp/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T12-01 | [`T12-01_gcp-permission-denied-fan-out-across-distinct-services-within-10.kql`](08-gcp/T12-01_gcp-permission-denied-fan-out-across-distinct-services-within-10.kql) | GCP permission-denied fan-out across distinct services within 10 minutes | Fingerprint | T1580, T1087.004 |
| T12-02 | [`T12-02_gcp-secret-manager-bulk-secret-sweep-by-one-principal-within-10.kql`](08-gcp/T12-02_gcp-secret-manager-bulk-secret-sweep-by-one-principal-within-10.kql) | GCP Secret Manager bulk secret sweep by one principal within 10 minutes | Fingerprint | T1552.001, T1555.006 |
| T12-03 | [`T12-03_gcp-service-account-key-creation-token-impersonation-and-new-add.kql`](08-gcp/T12-03_gcp-service-account-key-creation-token-impersonation-and-new-add.kql) | GCP service account key creation, token impersonation, and new-address or dormant service account activity | Fingerprint | T1098.001, T1078.004, T1550.001 |

## Data (`09-data/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T6-00 | [`T6-00_data-overview-count-tiles.kql`](09-data/T6-00_data-overview-count-tiles.kql) | Data overview count tiles | Fingerprint + IOC | T1041, T1567, T1530, T1114.002 |
| T6-01 | [`T6-01_web-downloads-by-file-and-endpoint.kql`](09-data/T6-01_web-downloads-by-file-and-endpoint.kql) | Web downloads by file and endpoint | Fingerprint + IOC | T1041, T1005, T1560 |
| T6-02 | [`T6-02_transfer-volume-by-five-minute-window-and-response-size-band.kql`](09-data/T6-02_transfer-volume-by-five-minute-window-and-response-size-band.kql) | Transfer volume by five-minute window and response size band | Fingerprint + IOC | T1041, T1030, T1059 |
| T6-03 | [`T6-03_outbound-traffic-to-request-capture-and-transfer-services.kql`](09-data/T6-03_outbound-traffic-to-request-capture-and-transfer-services.kql) | Outbound traffic to request-capture and transfer services | Fingerprint | T1567, T1041, T1048, T1071.001 |
| T6-04 | [`T6-04_storage-list-and-read-bursts-with-account-key-or-sas.kql`](09-data/T6-04_storage-list-and-read-bursts-with-account-key-or-sas.kql) | Storage list and read bursts with account key or SAS | Fingerprint | T1530, T1619 |
| T6-05 | [`T6-05_blob-written-and-deleted-within-seconds-write-permission-test.kql`](09-data/T6-05_blob-written-and-deleted-within-seconds-write-permission-test.kql) | Blob written and deleted within seconds (write permission test) | Fingerprint | T1530, T1580, T1070.004 |
| T6-06 | [`T6-06_sharepoint-and-onedrive-access-by-applications.kql`](09-data/T6-06_sharepoint-and-onedrive-access-by-applications.kql) | SharePoint and OneDrive access by applications | Fingerprint | T1213.002, T1530, T1567 |
| T6-07 | [`T6-07_mailbox-access-tied-to-suspect-sessions.kql`](09-data/T6-07_mailbox-access-tied-to-suspect-sessions.kql) | Mailbox access tied to suspect sessions | IOC-driven | T1114.002, T1114.003, T1564.008 |
| T6-08 | [`T6-08_periodic-fixed-interval-outbound-beacons-and-implant-check-in-pa.kql`](09-data/T6-08_periodic-fixed-interval-outbound-beacons-and-implant-check-in-pa.kql) | Periodic fixed-interval outbound beacons and implant check-in paths | Fingerprint | T1071.001, T1029, T1059 |
| T6-09 | [`T6-09_database-audit-logs-staging-tables-bulk-table-drops-and-payment.kql`](09-data/T6-09_database-audit-logs-staging-tables-bulk-table-drops-and-payment.kql) | Database audit logs: staging tables, bulk table drops and payment table reads or wipes | Fingerprint | T1005, T1074, T1485, T1070 |

## Persistence (`10-persistence/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T7-00 | [`T7-00_persistence-overview-count-tiles.kql`](10-persistence/T7-00_persistence-overview-count-tiles.kql) | Persistence overview count tiles | Fingerprint + IOC | T1098, T1136, T1078 |
| T7-01 | [`T7-01_persistence-inventory.kql`](10-persistence/T7-01_persistence-inventory.kql) | Persistence inventory | Fingerprint | T1098.001, T1136, T1053.005, T1543.003, T1114.003, T1546 |
| T7-02 | [`T7-02_containment-actions-observed.kql`](10-persistence/T7-02_containment-actions-observed.kql) | Containment actions observed | Coverage | T1531, T1098 |
| T7-03 | [`T7-03_after-containment-check.kql`](10-persistence/T7-03_after-containment-check.kql) | After-containment check | IOC-driven | T1078, T1550.001, T1528 |
| T7-04 | [`T7-04_storage-account-key-exposure-and-rotation.kql`](10-persistence/T7-04_storage-account-key-exposure-and-rotation.kql) | Storage account key exposure and rotation | Fingerprint | T1552, T1528 |
| T7-05 | [`T7-05_storage-account-posture-current-state-azure-resource-graph.arg.kql`](10-persistence/T7-05_storage-account-posture-current-state-azure-resource-graph.arg.kql) | Storage account posture (current state, Azure Resource Graph) | Posture | T1530, T1552 |
| T7-06 | [`T7-06_key-vault-posture-current-state-azure-resource-graph.arg.kql`](10-persistence/T7-06_key-vault-posture-current-state-azure-resource-graph.arg.kql) | Key Vault posture (current state, Azure Resource Graph) | Posture | T1555.006, T1485 |
| T7-07 | [`T7-07_applications-with-high-privilege-or-directory-write-permissions.kql`](10-persistence/T7-07_applications-with-high-privilege-or-directory-write-permissions.kql) | Applications with high privilege or directory write permissions (OAuthAppInfo) | Posture | T1098.003, T1199, T1528 |
| T7-08 | [`T7-08_host-implant-persistence-and-masqueraded-system-binaries.kql`](10-persistence/T7-08_host-implant-persistence-and-masqueraded-system-binaries.kql) | Host implant persistence and masqueraded system binaries | Fingerprint | T1547.001, T1053, T1036.005, T1546.004 |

## AI agents (`11-ai-agents/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T10-00 | [`T10-00_ai-agents-overview-count-tiles.kql`](11-ai-agents/T10-00_ai-agents-overview-count-tiles.kql) | AI agents overview count tiles | Fingerprint | T1071.001, T1059, T1552, T1078.004 |
| T10-01 | [`T10-01_hosts-calling-public-model-endpoints.kql`](11-ai-agents/T10-01_hosts-calling-public-model-endpoints.kql) | Hosts calling public model endpoints | Fingerprint | T1071.001, T1102, T1567 |
| T10-02 | [`T10-02_agent-runtimes-local-model-servers-and-browser-automation-on-hos.kql`](11-ai-agents/T10-02_agent-runtimes-local-model-servers-and-browser-automation-on-hos.kql) | Agent runtimes, local model servers and browser automation on hosts | Fingerprint | T1059, T1072, T1185 |
| T10-03 | [`T10-03_agent-instruction-and-configuration-files-written.kql`](11-ai-agents/T10-03_agent-instruction-and-configuration-files-written.kql) | Agent instruction and configuration files written | Fingerprint | T1546, T1554, T1059 |
| T10-04 | [`T10-04_sign-ins-that-carry-agent-identity-details.kql`](11-ai-agents/T10-04_sign-ins-that-carry-agent-identity-details.kql) | Sign-ins that carry agent identity details | Fingerprint | T1078.004, T1550.001 |
| T10-05 | [`T10-05_key-deployment-and-connection-operations-on-ai-services.kql`](11-ai-agents/T10-05_key-deployment-and-connection-operations-on-ai-services.kql) | Key, deployment and connection operations on AI services | Fingerprint | T1552, T1496, T1578 |
| T10-06 | [`T10-06_ai-service-request-volume-by-caller-address.kql`](11-ai-agents/T10-06_ai-service-request-volume-by-caller-address.kql) | AI service request volume by caller address | Fingerprint | T1496, T1078, T1552 |
| T10-07 | [`T10-07_enterprise-agent-activity-inventory-copilotactivity.kql`](11-ai-agents/T10-07_enterprise-agent-activity-inventory-copilotactivity.kql) | Enterprise agent activity inventory (CopilotActivity) | Fingerprint | T1078, T1213 |
| T10-08 | [`T10-08_ai-agent-inventory-and-risky-configuration-agentsinfo.kql`](11-ai-agents/T10-08_ai-agent-inventory-and-risky-configuration-agentsinfo.kql) | AI agent inventory and risky configuration (AgentsInfo) | Posture | T1078.004, T1098 |
| T10-09 | [`T10-09_risky-ai-agents-and-agent-risk-detections-microsoft-entra-id-pro.kql`](11-ai-agents/T10-09_risky-ai-agents-and-agent-risk-detections-microsoft-entra-id-pro.kql) | Risky AI agents and agent risk detections (Microsoft Entra ID Protection) | Fingerprint | T1078.004 |
| T10-10 | [`T10-10_agent-identity-lifecycle-and-directory-changes-made-by-agent-ide.kql`](11-ai-agents/T10-10_agent-identity-lifecycle-and-directory-changes-made-by-agent-ide.kql) | Agent identity lifecycle, and directory changes made by agent identities | Fingerprint | T1098, T1136.003 |
| T10-11 | [`T10-11_hosts-listening-on-agent-console-ports.kql`](11-ai-agents/T10-11_hosts-listening-on-agent-console-ports.kql) | Hosts listening on agent console ports | Fingerprint | T1071.001, T1588.002 |
| T10-12 | [`T10-12_hosts-that-reach-model-endpoints-together-with-search-or-messagi.kql`](11-ai-agents/T10-12_hosts-that-reach-model-endpoints-together-with-search-or-messagi.kql) | Hosts that reach model endpoints together with search or messaging services, or send the tooling client string outbound | Fingerprint | T1071.001, T1102, T1588.007 |
| T10-13 | [`T10-13_ai-agent-cli-or-wrapper-spawning-security-and-attack-tools.kql`](11-ai-agents/T10-13_ai-agent-cli-or-wrapper-spawning-security-and-attack-tools.kql) | AI agent CLI or wrapper spawning security and attack tools | Fingerprint | T1059, T1046, T1110 |
| T10-14 | [`T10-14_offensive-agent-framework-artifacts-sandboxes-command-wrappers-a.kql`](11-ai-agents/T10-14_offensive-agent-framework-artifacts-sandboxes-command-wrappers-a.kql) | Offensive agent framework artifacts, sandboxes, command wrappers and local tool servers on hosts | Fingerprint | T1059, T1588.002, T1610 |
| T10-15 | [`T10-15_outbound-proxy-and-dns-traffic-to-offensive-agent-console-apis-u.kql`](11-ai-agents/T10-15_outbound-proxy-and-dns-traffic-to-offensive-agent-console-apis-u.kql) | Outbound proxy and DNS traffic to offensive agent console APIs, update checks, telemetry and tool servers | Fingerprint | T1071.001, T1588.002 |

## Sweep and investigate (`12-sweep-and-investigate/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T8-00 | [`T8-00_values-loaded-on-this-tab.kql`](12-sweep-and-investigate/T8-00_values-loaded-on-this-tab.kql) | Values loaded on this tab | IOC-driven | T1078, T1071 |
| T8-01 | [`T8-01_parsed-suspect-values-exactly-what-the-workbook-will-match.kql`](12-sweep-and-investigate/T8-01_parsed-suspect-values-exactly-what-the-workbook-will-match.kql) | Parsed suspect values: exactly what the workbook will match | IOC-driven | T1078, T1071 |
| T8-02 | [`T8-02_hit-matrix-first-and-last-seen-per-source.kql`](12-sweep-and-investigate/T8-02_hit-matrix-first-and-last-seen-per-source.kql) | Hit matrix: first and last seen per source | IOC-driven | T1078, T1071 |
| T8-03 | [`T8-03_hits-over-time-by-source.kql`](12-sweep-and-investigate/T8-03_hits-over-time-by-source.kql) | Hits over time by source | IOC-driven | T1078, T1071 |
| T8-04 | [`T8-04_events-in-time-order.kql`](12-sweep-and-investigate/T8-04_events-in-time-order.kql) | Events in time order | IOC-driven | T1078, T1071 |
| T8-05 | [`T8-05_expansion-candidates-addresses-and-identities-seen-alongside.kql`](12-sweep-and-investigate/T8-05_expansion-candidates-addresses-and-identities-seen-alongside.kql) | Expansion candidates: addresses and identities seen alongside | IOC-driven | T1078, T1071 |
| T8-06 | [`T8-06_suspect-user-agents-across-web-sign-in-and-graph-logs.kql`](12-sweep-and-investigate/T8-06_suspect-user-agents-across-web-sign-in-and-graph-logs.kql) | Suspect user agents across web, sign-in and Graph logs | IOC-driven | T1071.001, T1078 |
| T8-07 | [`T8-07_file-hash-sweep-across-process-file-and-sysmon-events.kql`](12-sweep-and-investigate/T8-07_file-hash-sweep-across-process-file-and-sysmon-events.kql) | File hash sweep across process, file and Sysmon events | IOC-driven | T1204, T1105, T1036 |

## Visibility gaps (`13-visibility-gaps/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| T9-01 | [`T9-01_known-blind-spots-and-whether-this-workspace-closes-them.kql`](13-visibility-gaps/T9-01_known-blind-spots-and-whether-this-workspace-closes-them.kql) | Known blind spots and whether this workspace closes them | Coverage | TA0005, T1562 |

## Drill-down (every hunting tab) (`99-shared-and-parameters/`)

| ID | Query file | Title | Type | MITRE ATT&CK |
|---|---|---|---|---|
| SEL-01 | [`SEL-01_timeline-for-the-selected-row-hourly-roll-up-across-web-sign-in.kql`](99-shared-and-parameters/SEL-01_timeline-for-the-selected-row-hourly-roll-up-across-web-sign-in.kql) | Timeline for the selected row: hourly roll-up across web, sign-in, directory, Graph, Azure, Key Vault, storage, Microsoft 365 and endpoint logs | IOC-driven | T1078, T1071 |
| PARAM-IocJson | [`PARAM-IocJson_suspect-ioc-and-watchlist-parser.kql`](99-shared-and-parameters/PARAM-IocJson_suspect-ioc-and-watchlist-parser.kql) | Parses Suspect IPs/CIDRs, app IDs, accounts, user agents, token IDs, SHA-256 hashes, and optional Sentinel watchlist into JSON | Parameter | |
| PARAM-FilterJson | [`PARAM-FilterJson_allowlist-parser.kql`](99-shared-and-parameters/PARAM-FilterJson_allowlist-parser.kql) | Parses allowlisted IPs/CIDRs and allowlisted identities into JSON | Parameter | |
| PARAM-ScopeNote | [`PARAM-ScopeNote_active-scope-banner.kql`](99-shared-and-parameters/PARAM-ScopeNote_active-scope-banner.kql) | Builds the human-readable active scope summary banner shown under the workbook parameters | Parameter | |
| PARAM-Avail | [`PARAM-Avail_table-availability-check.kql`](99-shared-and-parameters/PARAM-Avail_table-availability-check.kql) | Checks which Log Analytics tables have rows in the hunt window to drive visibility-gap notices | Parameter | |

