# Microsoft Defender XDR Advanced Hunting queries for ARTEX

Copy-paste Advanced Hunting KQL queries adapted from the v6.4 Sentinel workbook to detect and hunt ARTEX and similar automated, agent-driven offensive tooling. This folder contains 56 interactive hunting queries and 10 Defender XDR custom detection rules across 19 generic Defender XDR and Microsoft Entra tables.

The query files use Defender table names and do not require Sentinel workbook placeholders. Paste one `.kql` file into **Hunting -> Advanced hunting** in the Defender portal. Execution depends on your tenant's licenses, permissions, and available tables. Check the `let` inputs before interpreting results.

## Schema currency

Every table and column in this folder was verified on 2026-12-09 against the Microsoft Learn Defender XDR advanced hunting schema reference (pages updated 2026-12-05).

- `EntraIdSignInEvents` replaces the deprecated `AADSignInEventsBeta` table, and `EntraIdDeviceId` replaces `AadDeviceId`.
- `EntraIdSpnSignInEvents` replaces the deprecated `AADSpnSignInEventsBeta` table.
- `AgentsInfo` replaces the deprecated `AIAgentsInfo` table.
- `GraphAPIAuditEvents` uses `IpAddress` (not `IPAddress`) and stores `ResponseStatusCode` as a string.
- `IdentityInfo` uses `IdentityEnvironment` instead of the deprecated `SourceProvider` column and is a snapshot table without `Timestamp`.

## Quick start

1. Run [`00-start/AH-T0-01_telemetry-readiness-and-table-coverage.kql`](00-start/AH-T0-01_telemetry-readiness-and-table-coverage.kql) first to see which of the 19 tables contain data in your tenant.
2. Run [`01-overview/AH-OV-01_alert-clusters-multiple-alerts-per-entity.kql`](01-overview/AH-OV-01_alert-clusters-multiple-alerts-per-entity.kql) and [`01-overview/AH-OV-02_source-ip-triage-score-across-defender-planes.kql`](01-overview/AH-OV-02_source-ip-triage-score-across-defender-planes.kql) to rank active alert clusters and source IPs.
3. Work through `02-hosts/`, `03-credentials/`, `04-identity/`, `05-data/`, `06-persistence/`, and `07-ai-agents/`. Default `Lookback` is `7d` (change to `30d` for wider hunts).
4. Add confirmed addresses, accounts, app IDs, token IDs, or hashes into the editable `let Suspect*` lists in `08-sweep-and-investigate/` and `06-persistence/AH-T6-04_after-containment-activity-check.kql`.
5. Deploy high-signal scheduled and Continuous (NRT) rules from [`custom-detections/`](custom-detections/README.md).

## Tables used

| Product or source | Tables |
|---|---|
| Defender for Endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceEvents`, `DeviceLogonEvents`, `DeviceInfo` |
| Defender for Identity | `IdentityLogonEvents`, `IdentityQueryEvents`, `IdentityDirectoryEvents`, `IdentityInfo` |
| Microsoft Entra ID and Graph | `EntraIdSignInEvents`, `EntraIdSpnSignInEvents`, `GraphAPIAuditEvents` |
| Defender for Cloud Apps and Agent 365 | `CloudAppEvents`, `OAuthAppInfo`, `AgentsInfo` |
| Defender XDR Alerts | `AlertInfo`, `AlertEvidence` |

## Workbook coverage gaps in generic Advanced Hunting

Some Microsoft Sentinel workbook tabs depend on cloud resource, WAF, web server, or third-party log tables that are not part of the generic Defender XDR Advanced Hunting schema. Use the Sentinel workbook and [`../queries/`](../queries/README.md) for these planes:

| Sentinel workbook plane | Sentinel tables not in generic Defender AH | Partial coverage here |
|---|---|---|
| Web access and WAF logs (`02-web/`) | `AzureDiagnostics`, `AGWAccessLogs`, `AppServiceHTTPLogs`, `W3CIISLog`, `CommonSecurityLog` | Endpoint web-worker shells, script drops, and markers in `02-hosts/` |
| Azure Resource Manager and Key Vault (`06-azure/`, `04-credentials/`) | `AzureActivity`, `AZKVAuditLogs`, `AKSAudit`, `AKSAuditAdmin`, `AzureDevOpsAuditing`, `GitHubAuditLogs*_CL` | Endpoint Run Command/CSE artifacts (`AH-T2-04`), metadata requests (`AH-T3-02`), and `CloudAppEvents` directory/SaaS actions |
| AWS and GCP (`07-aws/`, `08-gcp/`) | `AWSCloudTrail`, `GCPAuditLogs` | None in generic Defender AH; use Sentinel workbook |
| Azure Storage and SQL audit (`09-data/`) | `StorageBlobLogs`, `StorageFileLogs`, `AzureDiagnostics` | SharePoint, OneDrive, and Exchange via `CloudAppEvents` (`AH-T5-03`) and host exfil/beacons (`AH-T5-01`, `AH-T5-02`) |

## Folders

| Folder | Focus | Queries |
|---|---|---|
| [`00-start/`](00-start) | Start and telemetry readiness | 2 |
| [`01-overview/`](01-overview) | Overview and cross-plane triage | 2 |
| [`02-hosts/`](02-hosts) | Hosts and web shells | 13 |
| [`03-credentials/`](03-credentials) | Credentials | 11 |
| [`04-identity/`](04-identity) | Identity and Microsoft Graph | 9 |
| [`05-data/`](05-data) | Data, beacons, and exfiltration | 3 |
| [`06-persistence/`](06-persistence) | Persistence and post-containment | 4 |
| [`07-ai-agents/`](07-ai-agents) | AI agents and offensive agent frameworks | 9 |
| [`08-sweep-and-investigate/`](08-sweep-and-investigate) | Sweep and investigate | 3 |
| [`custom-detections/`](custom-detections) | Custom detection rules | 10 |

## Static schema verification

Run the included verifier after any query change to validate every `.kql` file against [`tools/defender-xdr-schema.json`](tools/defender-xdr-schema.json):

```bash
python advanced-hunting/tools/verify_queries.py
```

The verifier checks names against the bundled snapshot, direct column references, headers, brackets, placeholders, and custom detection conventions. It does not execute KQL. For a repeatable local engine run and the separate Defender lab procedure, use [the verification skill](../.github/skills/verify-advanced-hunting/SKILL.md).

The default indicators cover multiple frameworks. In [the cited upstream v2.12.0 indicator file](https://github.com/ThreatDefence/agentic-attack-detections/blob/v2.12.0/iocs/indicators.csv), only 8 of the 30 default hashes are tagged `artex`. A hash match identifies file content, not the actor, intent, or origin of an execution. Check the source, confidence and reporting date before escalating an indicator hit.

The [reviewed defaults](tools/reported-indicators.json) contain **113 IPs, 57 domains, and 30 SHA-256 values**. Each matched the value **and type** in the pinned source; entries past their upstream `review_by` date on 2026-12-09 were excluded. The separate callback-service list is a hunting heuristic, not a list of confirmed hostile infrastructure. These are the Defender pack defaults, not a revision of the Sentinel workbook.

The static verifier checks the query copies against the reviewed defaults. To repeat the provenance check, download the **raw** `indicators.csv` from the linked tag without converting its line endings, then run `python advanced-hunting/tools/verify_queries.py --indicator-source indicators.csv`. It verifies the file's SHA-256 before comparing values and review dates. A source change requires a new review, not just a checksum edit.

In the `AH-T8-02` hash sweep, `MatchField` identifies the event's file/image hash or the initiating process hash. `Files`, `Folders`, and `Cmds` describe the matching side; `Accounts` are from the source event. If both hashes match, the event contributes to both field groups. Do not sum those groups as unique events.

## Start and telemetry readiness (`00-start/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T0-01 | [`AH-T0-01_telemetry-readiness-and-table-coverage.kql`](00-start/AH-T0-01_telemetry-readiness-and-table-coverage.kql) (Telemetry readiness and table coverage) | Coverage | TA0005 | `DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceEvents, AlertInfo, AlertEvidence, EntraIdSignInEvents, EntraIdSpnSignInEvents, GraphAPIAuditEvents, CloudAppEvents, IdentityLogonEvents, IdentityDirectoryEvents, DeviceInfo, DeviceLogonEvents, DeviceRegistryEvents, IdentityQueryEvents, OAuthAppInfo, AgentsInfo, IdentityInfo` |
| AH-T0-02 | [`AH-T0-02_internet-facing-devices-and-endpoint-telemetry.kql`](00-start/AH-T0-02_internet-facing-devices-and-endpoint-telemetry.kql) (Internet-facing devices and endpoint telemetry) | Coverage | TA0005, T1190 | `DeviceInfo, DeviceProcessEvents, DeviceNetworkEvents` |
## Overview and cross-plane triage (`01-overview/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-OV-01 | [`AH-OV-01_alert-clusters-multiple-alerts-per-entity.kql`](01-overview/AH-OV-01_alert-clusters-multiple-alerts-per-entity.kql) (Alert clusters: multiple alerts per entity) | Fingerprint | T1078, T1190, T1059, T1098 | `AlertInfo, AlertEvidence` |
| AH-OV-02 | [`AH-OV-02_source-ip-triage-score-across-defender-planes.kql`](01-overview/AH-OV-02_source-ip-triage-score-across-defender-planes.kql) (Source IP triage score across Defender planes) | Fingerprint | T1190, T1078.004, T1552, T1580, T1087.004, T1530 | `EntraIdSignInEvents, EntraIdSpnSignInEvents, GraphAPIAuditEvents, CloudAppEvents, DeviceNetworkEvents, AlertEvidence, AlertInfo` |
## Hosts and web shells (`02-hosts/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T2-01 | [`AH-T2-01_web-worker-spawning-shells-and-tools.kql`](02-hosts/AH-T2-01_web-worker-spawning-shells-and-tools.kql) (Web worker spawning shells and tools) | Fingerprint | T1505.003, T1059.001, T1059.003, T1059.004 | `DeviceProcessEvents` |
| AH-T2-02 | [`AH-T2-02_privilege-escalation-tooling-and-short-renamed-binaries.kql`](02-hosts/AH-T2-02_privilege-escalation-tooling-and-short-renamed-binaries.kql) (Privilege escalation tooling and short renamed binaries) | Fingerprint | T1068, T1134.001, T1036.003 | `DeviceProcessEvents` |
| AH-T2-03 | [`AH-T2-03_process-bursts-under-web-worker-parents.kql`](02-hosts/AH-T2-03_process-bursts-under-web-worker-parents.kql) (Process bursts under web worker parents) | Fingerprint | T1059, T1082, T1087 | `DeviceProcessEvents` |
| AH-T2-04 | [`AH-T2-04_azure-vm-run-command-and-custom-script-extension-endpoint.kql`](02-hosts/AH-T2-04_azure-vm-run-command-and-custom-script-extension-endpoint.kql) (Azure VM Run Command and Custom Script Extension endpoint evidence) | Fingerprint | T1651, T1059.001, T1059.004 | `DeviceProcessEvents, DeviceFileEvents` |
| AH-T2-05 | [`AH-T2-05_scripts-and-binaries-written-by-web-or-db-processes.kql`](02-hosts/AH-T2-05_scripts-and-binaries-written-by-web-or-db-processes.kql) (Scripts and binaries written by web or database processes) | Fingerprint | T1505.003, T1105, T1036 | `DeviceFileEvents` |
| AH-T2-06 | [`AH-T2-06_remote-execution-tooling-after-web-worker-shell.kql`](02-hosts/AH-T2-06_remote-execution-tooling-after-web-worker-shell.kql) (Remote execution tooling after a web worker shell) | Fingerprint | T1021.006, T1021.002, T1569.002, T1047 | `DeviceProcessEvents` |
| AH-T2-07 | [`AH-T2-07_execution-verification-markers-and-probe-names.kql`](02-hosts/AH-T2-07_execution-verification-markers-and-probe-names.kql) (Execution verification markers and probe names) | Fingerprint | T1059, T1036 | `DeviceProcessEvents` |
| AH-T2-08 | [`AH-T2-08_linux-scheduled-job-persistence-cron-at-systemd.kql`](02-hosts/AH-T2-08_linux-scheduled-job-persistence-cron-at-systemd.kql) (Linux scheduled job persistence: cron, at and systemd) | Fingerprint | T1053.003, T1053.002, T1053.006 | `DeviceFileEvents, DeviceProcessEvents` |
| AH-T2-09 | [`AH-T2-09_ci-build-steps-encoding-secrets-or-environment.kql`](02-hosts/AH-T2-09_ci-build-steps-encoding-secrets-or-environment.kql) (CI build steps encoding secrets or the environment) | Fingerprint | T1552, T1213, T1027 | `DeviceProcessEvents` |
| AH-T2-10 | [`AH-T2-10_weak-cmdline-signals-wallet-av-discovery-agent-oneliners.kql`](02-hosts/AH-T2-10_weak-cmdline-signals-wallet-av-discovery-agent-oneliners.kql) (Weak command-line signals: wallet, AV discovery and agent one-liners) | Fingerprint | T1552.001, T1518.001, T1018, T1105 | `DeviceProcessEvents` |
| AH-T2-11 | [`AH-T2-11_container-escape-docker-api-multi-resolver-dns.kql`](02-hosts/AH-T2-11_container-escape-docker-api-multi-resolver-dns.kql) (Container escape, Docker API and multi-resolver DNS) | Fingerprint | T1611, T1059, T1046, T1071.004 | `DeviceProcessEvents, DeviceNetworkEvents, DeviceEvents` |
| AH-T2-12 | [`AH-T2-12_python-pth-startup-hooks-and-cloud-credential-token-pairing.kql`](02-hosts/AH-T2-12_python-pth-startup-hooks-and-cloud-credential-token-pairing.kql) (Python .pth startup hooks and cloud credential token pairing) | Fingerprint | T1195.002, T1552.001, T1546 | `DeviceFileEvents, DeviceProcessEvents` |
| AH-T2-13 | [`AH-T2-13_east-west-tier-0-port-sweeps-and-denied-outbound-connections.kql`](02-hosts/AH-T2-13_east-west-tier-0-port-sweeps-and-denied-outbound-connections.kql) (East-west tier-0 port sweeps and denied outbound connection bursts) | Fingerprint | T1046, T1021, T1041 | `DeviceNetworkEvents` |
## Credentials (`03-credentials/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T3-01 | [`AH-T3-01_credential-and-process-dump-creation.kql`](03-credentials/AH-T3-01_credential-and-process-dump-creation.kql) (Credential and process dump creation) | Fingerprint | T1003.001, T1003 | `DeviceFileEvents, DeviceProcessEvents` |
| AH-T3-02 | [`AH-T3-02_managed-identity-and-cloud-metadata-token-requests.kql`](03-credentials/AH-T3-02_managed-identity-and-cloud-metadata-token-requests.kql) (Managed identity and cloud metadata token requests) | Fingerprint | T1552.005, T1528 | `DeviceNetworkEvents, DeviceProcessEvents` |
| AH-T3-03 | [`AH-T3-03_lsass-process-access.kql`](03-credentials/AH-T3-03_lsass-process-access.kql) (LSASS process access) | Fingerprint | T1003.001 | `DeviceEvents` |
| AH-T3-04 | [`AH-T3-04_ntds-and-sam-access.kql`](03-credentials/AH-T3-04_ntds-and-sam-access.kql) (NTDS and SAM access) | Fingerprint | T1003.002, T1003.003 | `DeviceFileEvents, DeviceProcessEvents` |
| AH-T3-05 | [`AH-T3-05_dcsync-and-directory-replication-mdi.kql`](03-credentials/AH-T3-05_dcsync-and-directory-replication-mdi.kql) (DCSync and directory replication) | Fingerprint | T1003.006 | `IdentityDirectoryEvents, IdentityQueryEvents` |
| AH-T3-06 | [`AH-T3-06_kerberoasting-and-rc4-ticket-requests-mdi.kql`](03-credentials/AH-T3-06_kerberoasting-and-rc4-ticket-requests-mdi.kql) (Kerberoasting and RC4 ticket requests) | Fingerprint | T1558.003 | `IdentityLogonEvents` |
| AH-T3-07 | [`AH-T3-07_adfs-key-material-and-certificate-export.kql`](03-credentials/AH-T3-07_adfs-key-material-and-certificate-export.kql) (AD FS key material and certificate export) | Fingerprint | T1552.004, T1606.002, T1003 | `DeviceProcessEvents, IdentityQueryEvents` |
| AH-T3-08 | [`AH-T3-08_multi-type-credential-and-secret-file-harvesting.kql`](03-credentials/AH-T3-08_multi-type-credential-and-secret-file-harvesting.kql) (Multi-type credential and secret file harvesting) | Fingerprint | T1552.001, T1552.004 | `DeviceFileEvents, DeviceProcessEvents` |
| AH-T3-09 | [`AH-T3-09_service-principal-credential-failures-and-fail-then-success.kql`](03-credentials/AH-T3-09_service-principal-credential-failures-and-fail-then-success.kql) (Service principal credential failures and fail-then-success) | Fingerprint | T1110.003, T1110.004, T1078.004 | `EntraIdSpnSignInEvents` |
| AH-T3-10 | [`AH-T3-10_decoy-and-honeytoken-touches.kql`](03-credentials/AH-T3-10_decoy-and-honeytoken-touches.kql) (Decoy and honeytoken touches) | IOC-driven | T1552, T1078, T1530 | `CloudAppEvents, DeviceFileEvents, DeviceProcessEvents, EntraIdSignInEvents, EntraIdSpnSignInEvents, IdentityLogonEvents` |
| AH-T3-11 | [`AH-T3-11_ad-cs-certificate-template-enumeration-and-request-activity.kql`](03-credentials/AH-T3-11_ad-cs-certificate-template-enumeration-and-request-activity.kql) (AD CS certificate template enumeration and enrollment abuse tooling) | Fingerprint | T1649 | `IdentityQueryEvents, DeviceProcessEvents` |
## Identity and Microsoft Graph (`04-identity/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T4-01 | [`AH-T4-01_workload-identity-signins-from-new-or-reported-ips.kql`](04-identity/AH-T4-01_workload-identity-signins-from-new-or-reported-ips.kql) (Workload identity sign-ins from new, suspect, or reported addresses) | Fingerprint | T1078.004, T1550.001 | `EntraIdSpnSignInEvents` |
| AH-T4-02 | [`AH-T4-02_spn-token-fanout-multiple-resources-in-15m.kql`](04-identity/AH-T4-02_spn-token-fanout-multiple-resources-in-15m.kql) (Service principal token fan-out across multiple resources in 15 minutes) | Fingerprint | T1078.004, T1526, T1528 | `EntraIdSpnSignInEvents` |
| AH-T4-03 | [`AH-T4-03_graph-api-enumeration-and-denied-bursts.kql`](04-identity/AH-T4-03_graph-api-enumeration-and-denied-bursts.kql) (Microsoft Graph API enumeration, denied bursts, and new endpoints) | Fingerprint | T1087.004, T1069.003, T1580, T1526 | `GraphAPIAuditEvents` |
| AH-T4-04 | [`AH-T4-04_graph-api-privileged-writes-and-token-multi-ip-reuse.kql`](04-identity/AH-T4-04_graph-api-privileged-writes-and-token-multi-ip-reuse.kql) (Microsoft Graph privileged writes and single access token used from multiple IPs) | Fingerprint | T1098.001, T1098.003, T1136.003, T1528, T1550.001 | `GraphAPIAuditEvents` |
| AH-T4-05 | [`AH-T4-05_device-code-and-headless-scripted-user-signins.kql`](04-identity/AH-T4-05_device-code-and-headless-scripted-user-signins.kql) (Device code sign-ins, headless or scripted clients, and delayed MFA completion) | Fingerprint | T1528, T1566, T1078.004, T1111 | `EntraIdSignInEvents` |
| AH-T4-06 | [`AH-T4-06_password-spray-rhythm-distributed-and-new-ua-bursts.kql`](04-identity/AH-T4-06_password-spray-rhythm-distributed-and-new-ua-bursts.kql) (Password spray rhythm, distributed low-per-IP spray, and new user-agent spray bursts) | Fingerprint | T1110.003, T1110.001 | `EntraIdSignInEvents` |
| AH-T4-07 | [`AH-T4-07_risky-user-signins-and-identity-protection-detections.kql`](04-identity/AH-T4-07_risky-user-signins-and-identity-protection-detections.kql) (Risky user sign-ins and Microsoft Entra ID Protection detections) | Fingerprint | T1078.004, T1110.003 | `EntraIdSignInEvents` |
| AH-T4-08 | [`AH-T4-08_directory-changes-credentials-roles-consent-and-probe-identities.kql`](04-identity/AH-T4-08_directory-changes-credentials-roles-consent-and-probe-identities.kql) (Directory changes: credentials, roles, consent, AD changes, and probe-named identities) | Fingerprint | T1098.001, T1098.003, T1136, T1484, T1036 | `CloudAppEvents, IdentityDirectoryEvents` |
| AH-T4-09 | [`AH-T4-09_onprem-kerberos-user-enum-spray-and-lateral-fanout.kql`](04-identity/AH-T4-09_onprem-kerberos-user-enum-spray-and-lateral-fanout.kql) (On-premises Kerberos user enumeration, password spray, and SMB or WinRM lateral fan-out) | Fingerprint | T1589, T1110.003, T1021.002, T1021.006 | `IdentityLogonEvents, DeviceNetworkEvents, DeviceLogonEvents` |
## Data, beacons, and exfiltration (`05-data/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T5-01 | [`AH-T5-01_outbound-traffic-to-request-capture-and-transfer-services.kql`](05-data/AH-T5-01_outbound-traffic-to-request-capture-and-transfer-services.kql) (Outbound traffic to request-capture and transfer services) | Fingerprint | T1567, T1041, T1048, T1071.001 | `DeviceNetworkEvents, DeviceEvents, DeviceProcessEvents` |
| AH-T5-02 | [`AH-T5-02_periodic-outbound-beacons-and-implant-checkins.kql`](05-data/AH-T5-02_periodic-outbound-beacons-and-implant-checkins.kql) (Periodic outbound beacons and implant check-ins) | Fingerprint | T1071.001, T1029, T1059 | `DeviceNetworkEvents, DeviceProcessEvents` |
| AH-T5-03 | [`AH-T5-03_sharepoint-onedrive-and-mailbox-access-by-apps-or-suspect-ips.kql`](05-data/AH-T5-03_sharepoint-onedrive-and-mailbox-access-by-apps-or-suspect-ips.kql) (SharePoint, OneDrive, and mailbox access by apps or suspect IPs) | Fingerprint | T1213.002, T1530, T1567, T1114.002, T1114.003, T1564.008 | `CloudAppEvents` |
## Persistence and post-containment (`06-persistence/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T6-01 | [`AH-T6-01_host-implant-persistence-and-masqueraded-binaries.kql`](06-persistence/AH-T6-01_host-implant-persistence-and-masqueraded-binaries.kql) (Host implant persistence and masqueraded binaries) | Fingerprint | T1547.001, T1053, T1036.005, T1546.004 | `DeviceProcessEvents, DeviceRegistryEvents, DeviceEvents, DeviceFileEvents` |
| AH-T6-02 | [`AH-T6-02_endpoint-and-cloud-persistence-inventory.kql`](06-persistence/AH-T6-02_endpoint-and-cloud-persistence-inventory.kql) (Endpoint and cloud persistence inventory) | Fingerprint | T1098.001, T1136, T1053.005, T1543.003, T1114.003, T1546 | `DeviceEvents, DeviceRegistryEvents, IdentityDirectoryEvents, CloudAppEvents` |
| AH-T6-03 | [`AH-T6-03_high-privilege-and-review-oauth-applications.kql`](06-persistence/AH-T6-03_high-privilege-and-review-oauth-applications.kql) (High-privilege and review OAuth applications) | Posture | T1098.003, T1199, T1528 | `OAuthAppInfo` |
| AH-T6-04 | [`AH-T6-04_after-containment-activity-check.kql`](06-persistence/AH-T6-04_after-containment-activity-check.kql) (After-containment activity check) | IOC-driven | T1078, T1550.001, T1528 | `EntraIdSignInEvents, EntraIdSpnSignInEvents, GraphAPIAuditEvents, CloudAppEvents, DeviceLogonEvents, DeviceNetworkEvents` |
## AI agents and offensive agent frameworks (`07-ai-agents/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T7-01 | [`AH-T7-01_hosts-calling-public-llm-model-endpoints.kql`](07-ai-agents/AH-T7-01_hosts-calling-public-llm-model-endpoints.kql) (Hosts calling public LLM model endpoints) | Fingerprint | T1071.001, T1102, T1567 | `DeviceNetworkEvents, DeviceInfo` |
| AH-T7-02 | [`AH-T7-02_agent-runtimes-local-llm-servers-and-browser-automation.kql`](07-ai-agents/AH-T7-02_agent-runtimes-local-llm-servers-and-browser-automation.kql) (Agent runtimes, local LLM servers, and browser automation) | Fingerprint | T1059, T1072, T1185 | `DeviceProcessEvents` |
| AH-T7-03 | [`AH-T7-03_agent-instruction-and-configuration-files-written.kql`](07-ai-agents/AH-T7-03_agent-instruction-and-configuration-files-written.kql) (Agent instruction and configuration files written) | Fingerprint | T1546, T1554, T1059 | `DeviceFileEvents` |
| AH-T7-04 | [`AH-T7-04_hosts-listening-on-agent-console-ports.kql`](07-ai-agents/AH-T7-04_hosts-listening-on-agent-console-ports.kql) (Hosts listening on agent console ports) | Fingerprint | T1071.001, T1588.002 | `DeviceNetworkEvents` |
| AH-T7-05 | [`AH-T7-05_hosts-reaching-llm-plus-search-or-messaging-endpoints.kql`](07-ai-agents/AH-T7-05_hosts-reaching-llm-plus-search-or-messaging-endpoints.kql) (Hosts reaching LLM plus search or messaging endpoints) | Fingerprint | T1071.001, T1102, T1588.007 | `DeviceNetworkEvents` |
| AH-T7-06 | [`AH-T7-06_ai-agent-cli-spawning-offensive-security-tools.kql`](07-ai-agents/AH-T7-06_ai-agent-cli-spawning-offensive-security-tools.kql) (AI agent CLI spawning offensive security tools) | Fingerprint | T1059, T1046, T1110 | `DeviceProcessEvents` |
| AH-T7-07 | [`AH-T7-07_offensive-agent-framework-artifacts-sandboxes-and-wrappers.kql`](07-ai-agents/AH-T7-07_offensive-agent-framework-artifacts-sandboxes-and-wrappers.kql) (Offensive agent framework artifacts, sandboxes, and wrappers) | Fingerprint | T1059, T1588.002, T1610 | `DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents` |
| AH-T7-08 | [`AH-T7-08_outbound-traffic-to-offensive-agent-consoles-and-telemetry.kql`](07-ai-agents/AH-T7-08_outbound-traffic-to-offensive-agent-consoles-and-telemetry.kql) (Outbound traffic to offensive agent consoles and telemetry) | Fingerprint | T1071.001, T1588.002 | `DeviceNetworkEvents, DeviceEvents` |
| AH-T7-09 | [`AH-T7-09_ai-agent-inventory-and-risky-configuration-agentsinfo.kql`](07-ai-agents/AH-T7-09_ai-agent-inventory-and-risky-configuration-agentsinfo.kql) (AI agent inventory and risky configuration) | Posture | T1078.004, T1098 | `AgentsInfo` |
## Sweep and investigate (`08-sweep-and-investigate/`)

| ID | Query file | Type | MITRE ATT&CK | Tables |
|---|---|---|---|---|
| AH-T8-01 | [`AH-T8-01_ioc-sweep-ips-domains-accounts-apps-across-defender-tables.kql`](08-sweep-and-investigate/AH-T8-01_ioc-sweep-ips-domains-accounts-apps-across-defender-tables.kql) (IOC sweep of IPs, domains, accounts, and apps) | IOC-driven | T1078, T1071 | `DeviceNetworkEvents, DeviceLogonEvents, DeviceProcessEvents, IdentityLogonEvents, EntraIdSignInEvents, EntraIdSpnSignInEvents, GraphAPIAuditEvents, CloudAppEvents, AlertEvidence` |
| AH-T8-02 | [`AH-T8-02_file-hash-sweep-process-file-and-alerts.kql`](08-sweep-and-investigate/AH-T8-02_file-hash-sweep-process-file-and-alerts.kql) (File hash sweep across process, file, and alert evidence) | IOC-driven | T1204, T1105, T1036 | `DeviceProcessEvents, DeviceFileEvents, AlertEvidence` |
| AH-T8-03 | [`AH-T8-03_suspect-user-agent-sweep-entra-and-cloud-apps.kql`](08-sweep-and-investigate/AH-T8-03_suspect-user-agent-sweep-entra-and-cloud-apps.kql) (Suspect user agent sweep across Entra and cloud apps) | IOC-driven | T1071.001, T1078 | `EntraIdSignInEvents, EntraIdSpnSignInEvents, CloudAppEvents` |
## Custom detection rules (`custom-detections/`)

See [`custom-detections/README.md`](custom-detections/README.md) for deployment instructions, NRT comment stripping, and entity mapping.

| ID | Query file | Frequency | Severity | MITRE ATT&CK | Table |
|---|---|---|---|---|---|
| CD-01 | [`CD-01_artex-execution-and-probe-markers.kql`](custom-detections/CD-01_artex-execution-and-probe-markers.kql) (ARTEX execution and probe markers) | Continuous (NRT) | High | T1059, T1036 | `DeviceProcessEvents` |
| CD-02 | [`CD-02_web-worker-spawning-shell-or-postex-tool.kql`](custom-detections/CD-02_web-worker-spawning-shell-or-postex-tool.kql) (Web worker spawning shell or post-exploitation tool) | Continuous (NRT) | High | T1505.003, T1059.001, T1059.003, T1059.004 | `DeviceProcessEvents` |
| CD-03 | [`CD-03_ai-agent-cli-spawning-offensive-security-tools.kql`](custom-detections/CD-03_ai-agent-cli-spawning-offensive-security-tools.kql) (AI agent CLI spawning offensive security tools) | Hourly | High | T1059, T1046, T1588.002 | `DeviceProcessEvents` |
| CD-04 | [`CD-04_offensive-agent-framework-process-artifacts.kql`](custom-detections/CD-04_offensive-agent-framework-process-artifacts.kql) (Offensive agent framework process artifacts) | Continuous (NRT) | High | T1059, T1588.002, T1610 | `DeviceProcessEvents` |
| CD-05 | [`CD-05_web-server-writing-script-or-artex-tooling-file.kql`](custom-detections/CD-05_web-server-writing-script-or-artex-tooling-file.kql) (Web server writing script or ARTEX tooling file) | Continuous (NRT) | High | T1505.003, T1105, T1036 | `DeviceFileEvents` |
| CD-06 | [`CD-06_reported-artex-infrastructure-or-callback-connection.kql`](custom-detections/CD-06_reported-artex-infrastructure-or-callback-connection.kql) (Connection to reported infrastructure or a callback service) | Continuous (NRT) | High | T1071, T1105 | `DeviceNetworkEvents` |
| CD-07 | [`CD-07_reported-artex-file-hash-execution.kql`](custom-detections/CD-07_reported-artex-file-hash-execution.kql) (Execution of a file matching a reported framework hash) | Continuous (NRT) | High | T1204, T1059 | `DeviceProcessEvents` |
| CD-08 | [`CD-08_spn-signin-from-reported-infra-or-tool-user-agent.kql`](custom-detections/CD-08_spn-signin-from-reported-infra-or-tool-user-agent.kql) (Service principal sign-in from reported infrastructure or tool user agent) | Hourly | High | T1078.004, T1071 | `EntraIdSpnSignInEvents` |
| CD-09 | [`CD-09_graph-api-token-used-from-multiple-ips.kql`](custom-detections/CD-09_graph-api-token-used-from-multiple-ips.kql) (Graph API token used from multiple IPs) | Hourly | High | T1528, T1550.001 | `GraphAPIAuditEvents` |
| CD-10 | [`CD-10_entra-signin-with-offensive-tool-user-agent.kql`](custom-detections/CD-10_entra-signin-with-offensive-tool-user-agent.kql) (Entra sign-in with offensive tool user agent) | Hourly | High | T1078.004, T1071 | `EntraIdSignInEvents` |
