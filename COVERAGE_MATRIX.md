# Coverage matrix

Every table and column the workbook reads, the tabs that use it, what produces it, and how sure the column name is.

- **High**: the column is in the Azure Monitor Logs table reference for that table (read from learn.microsoft.com on 2026-11-16).
- **Medium**: the column is created by the diagnostic pipeline and varies by resource type or connector version. It is read through `column_ifexists()` so a missing column gives an empty value, not an error.
- **Low**: custom table that you map yourself.
- **High (solution definition)**: a column of a custom `_CL` table (the GitHub audit tables). The Azure Monitor table reference does not document custom tables, so these were verified against the Microsoft Sentinel GitHub solution instead: Microsoft Sentinel GitHub solution (github.com/Azure/Azure-Sentinel, Solutions/GitHub): Data Connectors/GitHubAuditLogs_CCF/GitHubAuditLogs_Table.json (V2), Data Connectors/GitHubAuditLogs_AzStorage/table_GitHubAuditLogsV3.json (V3), Parsers/GitHubAuditData.yaml (polling table and event time), read on 2026-11-17. They are still read through `column_ifexists()`, as the solution parser reads them.

This file is generated from the same query text as the workbook, so it cannot list a column the workbook does not use.

## Tables and columns

| Table | Column | Tabs | Produced by | Confidence | Alternate names and fallback |
|---|---|---|---|---|---|
| AADAgentRiskEvents | AdditionalInfo | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | AgentDisplayName | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | AgentId | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | DetectedDateTime | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | Id | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | IdentityType | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | RiskDetail | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | RiskEventType | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | RiskEvidence | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | RiskLevel | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | RiskState | AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADAgentRiskEvents | TimeGenerated | Start, AI agents | Microsoft Entra ID diagnostic setting: agent risk events (ID Protection for agents) | High | Not needed |
| AADManagedIdentitySignInLogs | Agent | AI agents | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | AppId | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | ClientCredentialType | Identity, Persistence | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | IPAddress | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | Id | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | Location | Identity, Persistence | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | ResourceDisplayName | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | ResultType | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | ServicePrincipalCredentialKeyId | Identity, Persistence | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | ServicePrincipalId | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | ServicePrincipalName | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | TimeGenerated | Start, Identity, Persistence, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | UniqueTokenIdentifier | Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | High | Not needed |
| AADManagedIdentitySignInLogs | UserAgent | Identity, Persistence | Microsoft Entra ID diagnostic setting: ManagedIdentitySignInLogs | Medium | none known. Read with column_ifexists |
| AADNonInteractiveUserSignInLogs | Agent | AI agents | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | AppDisplayName | Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | AppId | AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | AuthenticationProtocol | Identity | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | IPAddress | AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | Id | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | OriginalTransferMethod | Identity | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | ResourceDisplayName | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | ResultType | AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | RiskEventTypes_V2 | Identity | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | RiskLevelDuringSignIn | Identity | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | SessionId | Data, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | TimeGenerated | Start, AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | UniqueTokenIdentifier | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | UserAgent | Identity, Sweep and investigate | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | UserId | Identity, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADNonInteractiveUserSignInLogs | UserPrincipalName | AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: NonInteractiveUserSignInLogs | High | Not needed |
| AADRiskyAgents | AgentDisplayName | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | Id | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | IdentityType | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | IsDeleted | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | IsEnabled | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | RiskDetail | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | RiskLastModifiedDateTime | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | RiskLevel | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | RiskState | AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyAgents | TimeGenerated | Start, AI agents | Microsoft Entra ID diagnostic setting: risky agents (ID Protection for agents) | High | Not needed |
| AADRiskyServicePrincipals | AccountEnabled | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | AppId | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | DisplayName | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | Id | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | RiskDetail | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | RiskLastUpdatedDateTime | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | RiskLevel | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | RiskState | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | ServicePrincipalType | Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyServicePrincipals | TimeGenerated | Start, Identity | Microsoft Entra ID diagnostic setting: RiskyServicePrincipals (needs Workload ID Premium) | High | Not needed |
| AADRiskyUsers | Id | Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADRiskyUsers | RiskDetail | Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADRiskyUsers | RiskLastUpdatedDateTime | Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADRiskyUsers | RiskLevel | Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADRiskyUsers | RiskState | Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADRiskyUsers | TimeGenerated | Start, Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADRiskyUsers | UserDisplayName | Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADRiskyUsers | UserPrincipalName | Identity | Microsoft Entra ID diagnostic setting: RiskyUsers | High | Not needed |
| AADServicePrincipalRiskEvents | ActivityDateTime | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | AdditionalInfo | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | AppId | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | DetectedDateTime | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | DetectionTimingType | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | Id | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | IpAddress | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | RiskDetail | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | RiskEventType | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | RiskLevel | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | RiskState | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | ServicePrincipalDisplayName | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | ServicePrincipalId | Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADServicePrincipalRiskEvents | TimeGenerated | Start, Identity | Microsoft Entra ID diagnostic setting: ServicePrincipalRiskEvents (needs Workload ID Premium) | High | Not needed |
| AADUserRiskEvents | ActivityDateTime | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | AdditionalInfo | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | DetectedDateTime | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | DetectionTimingType | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | Id | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | IpAddress | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | RiskDetail | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | RiskEventType | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | RiskLevel | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | RiskState | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | TimeGenerated | Start, Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | UserDisplayName | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | UserId | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADUserRiskEvents | UserPrincipalName | Identity | Microsoft Entra ID diagnostic setting: UserRiskEvents | High | Not needed |
| AADServicePrincipalSignInLogs | Agent | AI agents | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | AppId | Overview, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | ClientCredentialType | Identity, Persistence | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | IPAddress | Overview, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | Id | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | Location | Identity, Persistence | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | ResourceDisplayName | Credentials, Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | ResultType | Overview, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | ServicePrincipalCredentialKeyId | Credentials, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | ServicePrincipalId | Overview, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | ServicePrincipalName | Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | TimeGenerated | Start, Overview, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | UniqueTokenIdentifier | Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | UserAgent | Credentials | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | High | Not needed |
| AADServicePrincipalSignInLogs | UserAgent | Identity, Persistence | Microsoft Entra ID diagnostic setting: ServicePrincipalSignInLogs | Medium | none known. Read with column_ifexists |
| ADFActivityRun | ActivityType | Hosts | Data Factory diagnostic setting: ActivityRuns in resource-specific mode | High | Not needed |
| ADFActivityRun | ErrorMessage | Hosts | Data Factory diagnostic setting: ActivityRuns in resource-specific mode | High | Not needed |
| ADFActivityRun | PipelineName | Hosts | Data Factory diagnostic setting: ActivityRuns in resource-specific mode | High | Not needed |
| ADFActivityRun | TimeGenerated | Start, Hosts | Data Factory diagnostic setting: ActivityRuns in resource-specific mode | High | Not needed |
| ADFActivityRun | _ResourceId | Start, Hosts | Data Factory diagnostic setting: ActivityRuns in resource-specific mode | High | Not needed |
| ADFPipelineRun | PipelineName | Hosts | Data Factory diagnostic setting: PipelineRuns in resource-specific mode | High | Not needed |
| ADFPipelineRun | RunId | Hosts | Data Factory diagnostic setting: PipelineRuns in resource-specific mode | High | Not needed |
| ADFPipelineRun | Status | Hosts | Data Factory diagnostic setting: PipelineRuns in resource-specific mode | High | Not needed |
| ADFPipelineRun | TimeGenerated | Start, Hosts, Visibility gaps | Data Factory diagnostic setting: PipelineRuns in resource-specific mode | High | Not needed |
| ADFPipelineRun | _ResourceId | Start, Hosts | Data Factory diagnostic setting: PipelineRuns in resource-specific mode | High | Not needed |
| ADFSSignInLogs | AppDisplayName | Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | IPAddress | Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | ResourceDisplayName | Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | ResultType | Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | TimeGenerated | Start, Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | TokenIssuerName | Identity | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | UniqueTokenIdentifier | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | UserId | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| ADFSSignInLogs | UserPrincipalName | Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: ADFSSignInLogs (needs Entra Connect Health for AD FS) | High | Not needed |
| AGWAccessLogs | ClientIp | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | Host | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | HttpMethod | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | HttpStatus | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | OriginalHost | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | OriginalRequestUriWithArgs | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | RequestQuery | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | RequestUri | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | SentBytes | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | TimeGenerated | Start, Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | UserAgent | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWAccessLogs | _ResourceId | Start, Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Application Gateway diagnostic setting, access log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | Action | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | ClientIp | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | Hostname | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | Message | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | RequestUri | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | RuleId | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | RuleSetType | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | TimeGenerated | Start, Web, Visibility gaps | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AGWFirewallLogs | TransactionId | Web | Application Gateway diagnostic setting, firewall log in resource-specific mode | High | Not needed |
| AKSAudit | AuditId | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | Level | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | ObjectRef | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | RequestObject | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | RequestUri | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | ResponseStatus | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | SourceIps | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | TimeGenerated | Start, Azure, Visibility gaps | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | User | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | UserAgent | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | Verb | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAudit | _ResourceId | Azure | AKS diagnostic setting: Kubernetes audit logs (kube-audit), sent to resource-specific tables. Includes get and list requests, so it is large | High | Not needed |
| AKSAuditAdmin | AuditId | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | Level | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | ObjectRef | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | RequestObject | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | ResponseStatus | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | SourceIps | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | TimeGenerated | Start, Azure, Visibility gaps | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | User | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | UserAgent | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | Verb | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| AKSAuditAdmin | _ResourceId | Azure | AKS diagnostic setting: Kubernetes audit admin logs (kube-audit-admin), sent to resource-specific tables. Leaves out get and list requests | High | Not needed |
| ASimDnsActivityLogs | DnsQuery | Data, AI agents | Windows DNS Events through Azure Monitor Agent, or another ASIM DNS source | High | Not needed |
| ASimDnsActivityLogs | SrcHostname | Data, AI agents | Windows DNS Events through Azure Monitor Agent, or another ASIM DNS source | High | Not needed |
| ASimDnsActivityLogs | SrcIpAddr | Data, AI agents | Windows DNS Events through Azure Monitor Agent, or another ASIM DNS source | High | Not needed |
| ASimDnsActivityLogs | SrcProcessName | Data, AI agents | Windows DNS Events through Azure Monitor Agent, or another ASIM DNS source | High | Not needed |
| ASimDnsActivityLogs | TimeGenerated | Start, Data, AI agents, Visibility gaps | Windows DNS Events through Azure Monitor Agent, or another ASIM DNS source | High | Not needed |
| AWSCloudTrail | AwsEventId | AWS | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | ErrorCode | AWS, Credentials, Drill-down (every hunting tab), Sweep and investigate | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | EventName | AWS, Credentials, Drill-down (every hunting tab), Sweep and investigate | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | EventSource | AWS, Sweep and investigate, Drill-down (every hunting tab) | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | ManagementEvent | AWS | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | RecipientAccountId | AWS, Sweep and investigate, Drill-down (every hunting tab) | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | RequestParameters | AWS, Credentials | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | SourceIpAddress | AWS, Credentials, Drill-down (every hunting tab), Sweep and investigate | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | TimeGenerated | Start, AWS, Credentials, Drill-down (every hunting tab), Sweep and investigate | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | UserAgent | AWS | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | UserIdentityAccessKeyId | AWS, Sweep and investigate, Drill-down (every hunting tab) | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | UserIdentityAccountId | AWS | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | UserIdentityArn | AWS, Credentials, Drill-down (every hunting tab), Sweep and investigate | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | UserIdentityType | AWS | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | UserIdentityUserName | AWS, Sweep and investigate, Drill-down (every hunting tab) | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | High | Not needed |
| AWSCloudTrail | UserIdentityType | AWS | Amazon Web Services connector (CloudTrail management events; data events where the trail records them) | Medium | none known. Read with column_ifexists |
| AZFWApplicationRule | Action | Data, AI agents | Azure Firewall diagnostic setting: application rule log in resource-specific mode | High | Not needed |
| AZFWApplicationRule | Fqdn | Data, AI agents | Azure Firewall diagnostic setting: application rule log in resource-specific mode | High | Not needed |
| AZFWApplicationRule | SourceIp | Data, AI agents | Azure Firewall diagnostic setting: application rule log in resource-specific mode | High | Not needed |
| AZFWApplicationRule | TargetUrl | Data | Azure Firewall diagnostic setting: application rule log in resource-specific mode | High | Not needed |
| AZFWApplicationRule | TimeGenerated | Start, Data, AI agents, Visibility gaps | Azure Firewall diagnostic setting: application rule log in resource-specific mode | High | Not needed |
| AZKVAuditLogs | CallerIpAddress | Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AZKVAuditLogs | HttpStatusCode | Overview, Credentials, Azure, Persistence | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AZKVAuditLogs | Identity | Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AZKVAuditLogs | OperationName | Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AZKVAuditLogs | RequestUri | Overview, Credentials, Azure, Persistence | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AZKVAuditLogs | ResultSignature | Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AZKVAuditLogs | TimeGenerated | Start, Overview, Credentials, Azure, Persistence, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AZKVAuditLogs | _ResourceId | Start, Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Key Vault diagnostic setting AuditEvent in resource-specific mode | High | Not needed |
| AgentsInfo | AgentId | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | CreatedDateTime | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | DeclaredDataSources | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | DeclaredTools | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | EntraAgentID | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | LastUpdatedDateTime | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | LifecycleStatus | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | McpServers | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | Model | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | Name | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | Owners | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | Permissions | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | Platform | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | PublishedStatus | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | SharedWith | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | TimeGenerated | Start, AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AgentsInfo | ToolsAuthenticationType | AI agents | Microsoft Defender XDR connector: AgentsInfo | High | Not needed |
| AppServiceAuditLogs | Protocol | Hosts, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceAuditLogs | High | Not needed |
| AppServiceAuditLogs | TimeGenerated | Start, Hosts, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceAuditLogs | High | Not needed |
| AppServiceAuditLogs | User | Hosts, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceAuditLogs | High | Not needed |
| AppServiceAuditLogs | UserAddress | Hosts, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceAuditLogs | High | Not needed |
| AppServiceAuditLogs | UserDisplayName | Hosts | App Service diagnostic setting: AppServiceAuditLogs | High | Not needed |
| AppServiceAuditLogs | _ResourceId | Start, Hosts, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceAuditLogs | High | Not needed |
| AppServiceConsoleLogs | ResultDescription | Credentials | App Service diagnostic setting: AppServiceConsoleLogs | High | Not needed |
| AppServiceConsoleLogs | TimeGenerated | Start, Credentials | App Service diagnostic setting: AppServiceConsoleLogs | High | Not needed |
| AppServiceConsoleLogs | _ResourceId | Start, Credentials | App Service diagnostic setting: AppServiceConsoleLogs | High | Not needed |
| AppServiceHTTPLogs | CIp | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | CsHost | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | CsMethod | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | CsUriQuery | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | CsUriStem | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | CsUsername | Hosts | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | ScBytes | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | ScStatus | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | TimeGenerated | Start, Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | UserAgent | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AppServiceHTTPLogs | _ResourceId | Start, Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | App Service diagnostic setting: AppServiceHTTPLogs | High | Not needed |
| AuditLogs | InitiatedBy | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: AuditLogs | High | Not needed |
| AuditLogs | OperationName | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: AuditLogs | High | Not needed |
| AuditLogs | Result | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: AuditLogs | High | Not needed |
| AuditLogs | TargetResources | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: AuditLogs | High | Not needed |
| AuditLogs | TimeGenerated | Start, Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: AuditLogs | High | Not needed |
| AzureActivity | ActivityStatusValue | Overview, Hosts, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | ActivitySubstatusValue | Azure | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | Caller | Overview, Hosts, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | CallerIpAddress | Overview, Hosts, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | Claims | Overview, Hosts, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | CorrelationId | Overview, Hosts, Credentials, Identity, Azure | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | OperationNameValue | Overview, Hosts, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | Properties | Azure, Persistence | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | ResourceGroup | Azure | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | TimeGenerated | Start, Overview, Hosts, Credentials, Identity, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureActivity | _ResourceId | Hosts, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Azure Activity connector (subscription diagnostic setting) | High | Not needed |
| AzureDevOpsAuditing | ActorClientId | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | ActorDisplayName | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | ActorUPN | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | ActorUserId | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | AuthenticationMechanism | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | Details | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | IpAddress | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | OperationName | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | ProjectName | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | TimeGenerated | Start, Azure, Visibility gaps | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDevOpsAuditing | UserAgent | Azure | Azure DevOps audit stream to a Log Analytics workspace | High | Not needed |
| AzureDiagnostics | CallerIPAddress | Overview, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | Category | Start, Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | OperationName | Overview, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | Resource | Overview, Web, Hosts, Credentials, Azure, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | ResourceProvider | Start, Overview, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | ResultSignature | Overview, Credentials, Azure, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | TimeGenerated | Start, Overview, Web, Hosts, Credentials, Azure, Data, Persistence, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | _ResourceId | Start, Overview, Credentials, Azure, Persistence | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | High | Not needed |
| AzureDiagnostics | clientIP_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | clientIp_s (read as fallback). Read with column_ifexists |
| AzureDiagnostics | clientIp_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | clientIP_s (read as fallback), client_ip_s, clientIpAddress_s. Read with column_ifexists |
| AzureDiagnostics | hostName_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | host_s (read as fallback). Read with column_ifexists |
| AzureDiagnostics | host_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | hostName_s, originalHost_s. Read with column_ifexists |
| AzureDiagnostics | httpMethod_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known. Read with column_ifexists |
| AzureDiagnostics | httpStatusCode_d | Overview, Web, Hosts, Credentials, Azure, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | httpStatusCode_s (read as fallback). Read with column_ifexists |
| AzureDiagnostics | httpStatusCode_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | httpStatusCode_d (read as fallback). Read with column_ifexists |
| AzureDiagnostics | httpStatus_d | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | httpStatus_s. Read with column_ifexists |
| AzureDiagnostics | identity_claim_appid_g | Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | identity_claim_appid_s. Read with column_ifexists |
| AzureDiagnostics | identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier_g | Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | identity_claim_oid_g (read as fallback). Read with column_ifexists |
| AzureDiagnostics | identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s | Overview, Credentials, Azure, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | identity_claim_upn_s (read as fallback). Read with column_ifexists |
| AzureDiagnostics | identity_claim_oid_g | Overview, Credentials, Azure, Persistence | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | the long objectidentifier claim column (read first). Read with column_ifexists |
| AzureDiagnostics | identity_claim_upn_s | Overview, Credentials, Azure, Persistence | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | the long upn claim column (read first). Read with column_ifexists |
| AzureDiagnostics | originalHost_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | host_s (read as fallback). Read with column_ifexists |
| AzureDiagnostics | originalRequestUriWithArgs_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known. Read with column_ifexists |
| AzureDiagnostics | properties_s | AI agents | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known; holds a JSON text whose keys differ by service. Read with column_ifexists |
| AzureDiagnostics | requestQuery_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known; empty for Front Door, where the query string is part of requestUri_s. Read with column_ifexists |
| AzureDiagnostics | requestUri_s | Overview, Web, Hosts, Credentials, Azure, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known; Front Door logs the full URL here, Application Gateway logs the path. Read with column_ifexists |
| AzureDiagnostics | responseBytes_d | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | responseBytes_s (read as fallback). Read with column_ifexists |
| AzureDiagnostics | responseBytes_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | responseBytes_d (read as fallback). Read with column_ifexists |
| AzureDiagnostics | sentBytes_d | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | sentBytes_s. Read with column_ifexists |
| AzureDiagnostics | socketIP_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | socketIp_s. Read with column_ifexists |
| AzureDiagnostics | socketIp_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | socketIP_s (read as fallback). Front Door Standard and Premium only. Read with column_ifexists |
| AzureDiagnostics | sql_text_s | Data | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known. Read with column_ifexists |
| AzureDiagnostics | userAgent_s | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known. Read with column_ifexists |
| AzureDiagnostics | user_s | Data | Resource diagnostic settings in Azure diagnostics mode: Key Vault AuditEvent, Front Door access log, Application Gateway access log, AI services RequestResponse and Audit | Medium | none known. Read with column_ifexists |
| CommonSecurityLog | Activity | Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | Computer | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | DestinationHostName | Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | DestinationIP | Hosts, Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | DestinationPort | Hosts, AI agents | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | DeviceAction | Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | DeviceProduct | Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | DeviceVendor | Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | EventOutcome | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | RequestClientApplication | Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | RequestMethod | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | RequestURL | Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | SentBytes | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | SourceIP | Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | SourceUserName | Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CommonSecurityLog | TimeGenerated | Start, Overview, Web, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | CEF connector through Azure Monitor Agent (WAF, proxy, firewall) | High | Not needed |
| CopilotActivity | AIModelName | AI agents | Microsoft Copilot connector | Medium | not confirmed. Read with column_ifexists |
| CopilotActivity | AgentId | AI agents | Microsoft Copilot connector | Medium | not confirmed. Read with column_ifexists |
| CopilotActivity | AgentName | AI agents | Microsoft Copilot connector | Medium | not confirmed. Read with column_ifexists |
| CopilotActivity | RecordType | AI agents | Microsoft Copilot connector | Medium | not confirmed. Read with column_ifexists |
| CopilotActivity | SrcIpAddr | AI agents | Microsoft Copilot connector | Medium | not confirmed. Read with column_ifexists |
| CopilotActivity | Workload | AI agents | Microsoft Copilot connector | Medium | not confirmed. Read with column_ifexists |
| DeviceEvents | ActionType | Hosts, Credentials, Data, Persistence | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | AdditionalFields | Hosts, Credentials, Data, Persistence | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | DeviceName | Hosts, Credentials, Data, Persistence | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | FileName | Hosts, Credentials | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | InitiatingProcessAccountName | Credentials, Persistence | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | InitiatingProcessCommandLine | Data | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | InitiatingProcessFileName | Credentials, Data, Persistence | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | InitiatingProcessFolderPath | Credentials | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | ProcessCommandLine | Hosts | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceEvents | TimeGenerated | Start, Hosts, Credentials, Data, Persistence | Microsoft Defender XDR connector: DeviceEvents | High | Not needed |
| DeviceFileEvents | ActionType | Hosts, Credentials, Persistence, AI agents | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | DeviceName | Hosts, Credentials, Persistence, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | FileName | Hosts, Credentials, Persistence, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | FileSize | Credentials | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | FolderPath | Hosts, Credentials, Persistence, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | InitiatingProcessAccountName | Hosts, Credentials, Persistence, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | InitiatingProcessCommandLine | Hosts, Credentials, Sweep and investigate | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | InitiatingProcessFileName | Hosts, Credentials, Persistence, AI agents | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | InitiatingProcessParentFileName | Hosts | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | SHA256 | Hosts, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceFileEvents | TimeGenerated | Start, Hosts, Credentials, Persistence, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceFileEvents | High | Not needed |
| DeviceInfo | AdditionalFields | Start | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | DeviceId | Start | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | DeviceName | Start, AI agents | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | DeviceType | Start, AI agents | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | IsInternetFacing | Start | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | OSPlatform | Start, AI agents | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | OnboardingStatus | Start | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | PublicIP | Start | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceInfo | TimeGenerated | Start, AI agents | Microsoft Defender XDR connector: DeviceInfo | High | Not needed |
| DeviceLogonEvents | AccountName | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceLogonEvents | High | Not needed |
| DeviceLogonEvents | ActionType | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceLogonEvents | High | Not needed |
| DeviceLogonEvents | DeviceName | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceLogonEvents | High | Not needed |
| DeviceLogonEvents | LogonType | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceLogonEvents | High | Not needed |
| DeviceLogonEvents | RemoteIP | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceLogonEvents | High | Not needed |
| DeviceLogonEvents | TimeGenerated | Start, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceLogonEvents | High | Not needed |
| DeviceNetworkEvents | ActionType | Hosts, Identity, Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | DeviceName | Hosts, Credentials, Identity, Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | InitiatingProcessAccountName | Credentials, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | InitiatingProcessCommandLine | Hosts, Credentials, Data, AI agents | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | InitiatingProcessFileName | Hosts, Credentials, Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | InitiatingProcessFolderPath | Data | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | LocalPort | Hosts, AI agents | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | RemoteIP | Hosts, Credentials, Identity, Data, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | RemoteIPType | Hosts, Data | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | RemotePort | Hosts, Identity, Data | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | RemoteUrl | Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceNetworkEvents | TimeGenerated | Start, Hosts, Credentials, Identity, Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceNetworkEvents | High | Not needed |
| DeviceProcessEvents | AccountDomain | Hosts, Credentials, Data, AI agents | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | AccountName | Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | DeviceId | Start, AI agents | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | DeviceName | Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | FileName | Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | FolderPath | Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | InitiatingProcessCommandLine | Hosts, Credentials, Data, AI agents | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | InitiatingProcessFileName | Hosts, Credentials, Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | InitiatingProcessFolderPath | Hosts | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | InitiatingProcessId | AI agents | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | InitiatingProcessParentFileName | Hosts, Credentials, Data, AI agents | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | InitiatingProcessParentId | AI agents | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | ProcessCommandLine | Start, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | ProcessId | AI agents | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | SHA256 | Hosts, Credentials, Data, AI agents, Sweep and investigate | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceProcessEvents | TimeGenerated | Start, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Microsoft Defender XDR connector: DeviceProcessEvents | High | Not needed |
| DeviceRegistryEvents | DeviceName | Persistence | Microsoft Defender XDR connector: DeviceRegistryEvents | High | Not needed |
| DeviceRegistryEvents | InitiatingProcessAccountName | Persistence | Microsoft Defender XDR connector: DeviceRegistryEvents | High | Not needed |
| DeviceRegistryEvents | InitiatingProcessFileName | Persistence | Microsoft Defender XDR connector: DeviceRegistryEvents | High | Not needed |
| DeviceRegistryEvents | RegistryKey | Persistence | Microsoft Defender XDR connector: DeviceRegistryEvents | High | Not needed |
| DeviceRegistryEvents | RegistryValueData | Persistence | Microsoft Defender XDR connector: DeviceRegistryEvents | High | Not needed |
| DeviceRegistryEvents | RegistryValueName | Persistence | Microsoft Defender XDR connector: DeviceRegistryEvents | High | Not needed |
| DeviceRegistryEvents | TimeGenerated | Start, Persistence | Microsoft Defender XDR connector: DeviceRegistryEvents | High | Not needed |
| DnsEvents | ClientIP | Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | DNS connector (legacy agent) for Windows DNS servers | High | Not needed |
| DnsEvents | Computer | AI agents, Sweep and investigate, Drill-down (every hunting tab) | DNS connector (legacy agent) for Windows DNS servers | High | Not needed |
| DnsEvents | IPAddresses | Sweep and investigate, Drill-down (every hunting tab) | DNS connector (legacy agent) for Windows DNS servers | High | Not needed |
| DnsEvents | Name | Data, AI agents, Sweep and investigate, Drill-down (every hunting tab) | DNS connector (legacy agent) for Windows DNS servers | High | Not needed |
| DnsEvents | TimeGenerated | Start, Data, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | DNS connector (legacy agent) for Windows DNS servers | High | Not needed |
| DNSQueryLogs | QueryName | Data, AI agents | DNS diagnostic setting that writes query name and source address | High | Not needed |
| DNSQueryLogs | SourceIpAddress | Data, AI agents | DNS diagnostic setting that writes query name and source address | High | Not needed |
| DNSQueryLogs | TimeGenerated | Start, Data, AI agents, Visibility gaps | DNS diagnostic setting that writes query name and source address | High | Not needed |
| DNSQueryLogs | VirtualNetworkId | AI agents | DNS diagnostic setting that writes query name and source address | High | Not needed |
| Event | Computer | Start, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| Event | EventData | Hosts, Credentials, Data, AI agents, Sweep and investigate | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| Event | EventID | Start, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Visibility gaps | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| Event | EventLog | Persistence | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| Event | RenderedDescription | Persistence | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| Event | Source | Start, Hosts, Credentials, Data, AI agents, Sweep and investigate, Visibility gaps | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| Event | TimeGenerated | Start, Hosts, Credentials, Data, Persistence, AI agents, Sweep and investigate, Visibility gaps | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| Event | UserName | Persistence | Azure Monitor Agent data collection rule: Windows event logs (Sysmon operational log, System log) | High | Not needed |
| GCPAuditLogs | GCPResourceName | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | MethodName | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | PrincipalEmail | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | ProjectId | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | RequestMetadata | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | ServiceName | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | Status | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | StatusMessage | GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GCPAuditLogs | TimeGenerated | Start, GCP | Google Cloud Platform Audit Logs connector (Admin Activity and Data Access logs) | High | Not needed |
| GitHubAuditLogPolling_CL | action_s | Azure | GitHub Enterprise audit log connector (polling version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogPolling_CL | actor_ip_s | Azure | GitHub Enterprise audit log connector (polling version) | Low (unverified) | Not in the solution table definition or parser. Read with column_ifexists; if it is absent the value is empty |
| GitHubAuditLogPolling_CL | actor_s | Azure | GitHub Enterprise audit log connector (polling version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogPolling_CL | created_at_d | Azure | GitHub Enterprise audit log connector (polling version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type real), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogPolling_CL | org_s | Azure | GitHub Enterprise audit log connector (polling version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogPolling_CL | repo_s | Azure | GitHub Enterprise audit log connector (polling version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogPolling_CL | runner_name_s | Azure | GitHub Enterprise audit log connector (polling version) | Low (unverified) | Not in the solution table definition or parser. Read with column_ifexists; if it is absent the value is empty |
| GitHubAuditLogsV2_CL | Action | Azure | GitHub Enterprise audit log connector (current version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV2_CL | Actor | Azure | GitHub Enterprise audit log connector (current version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV2_CL | ActorIp | Azure | GitHub Enterprise audit log connector (current version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV2_CL | CreatedAt | Azure | GitHub Enterprise audit log connector (current version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type real), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV2_CL | Org | Azure | GitHub Enterprise audit log connector (current version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV2_CL | Repo | Azure | GitHub Enterprise audit log connector (current version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV2_CL | RunnerName | Azure | GitHub Enterprise audit log connector (current version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV3_CL | Action | Azure | GitHub Enterprise audit log connector (storage-based version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV3_CL | Actor | Azure | GitHub Enterprise audit log connector (storage-based version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV3_CL | ActorIp | Azure | GitHub Enterprise audit log connector (storage-based version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV3_CL | CreatedAt | Azure | GitHub Enterprise audit log connector (storage-based version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type real), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV3_CL | Org | Azure | GitHub Enterprise audit log connector (storage-based version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV3_CL | Repo | Azure | GitHub Enterprise audit log connector (storage-based version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| GitHubAuditLogsV3_CL | RunnerName | Azure | GitHub Enterprise audit log connector (storage-based version) | High (solution definition) | Verified against the Microsoft Sentinel GitHub solution definition (column type string), not against the Azure Monitor table reference, which does not document custom tables. Read with column_ifexists, as the solution parser does |
| MicrosoftGraphActivityLogs | AppId | Overview, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | IPAddress | Overview, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | RequestMethod | Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | RequestUri | Overview, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | ResponseSizeBytes | Identity | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | ResponseStatusCode | Overview, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | ServicePrincipalId | Overview, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | SignInActivityId | Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | TimeGenerated | Start, Overview, Identity, Persistence, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | UniqueTokenId | Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | UserAgent | Identity, Sweep and investigate | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| MicrosoftGraphActivityLogs | UserId | Overview, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: MicrosoftGraphActivityLogs | High | Not needed |
| NTANetAnalytics | AllowedOutFlows | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | BytesSrcToDest | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | DeniedOutFlows | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | DestIp | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | DestPort | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | DestSubnet | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | DestVm | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | FlowStatus | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | FlowType | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | SrcIp | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | SrcSubnet | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | SrcVm | Hosts | Virtual network flow logs with traffic analytics | High | Not needed |
| NTANetAnalytics | TimeGenerated | Start, Hosts, Visibility gaps | Virtual network flow logs with traffic analytics | High | Not needed |
| OAuthAppInfo | AddedOnTime | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | AppName | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | AppOrigin | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | AppStatus | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | ConsentedUsersCount | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | IsAdminConsented | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | LastUsedTime | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | OAuthAppId | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | Permissions | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | PrivilegeLevel | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | ServicePrincipalId | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | TimeGenerated | Start, Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OAuthAppInfo | VerifiedPublisher | Persistence | Microsoft Defender XDR connector: OAuthAppInfo (needs app governance in Defender for Cloud Apps) | High | Not needed |
| OfficeActivity | ActorIpAddress | Data | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | AppAccessContext | Data, Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | AppId | Data, Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | ClientIP | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | Client_IPAddress | Data, Persistence | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | MailboxOwnerUPN | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | OfficeObjectId | Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | OfficeWorkload | Start, Data, Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | Operation | Start, Data, Persistence, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | OperationProperties | Data | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | Parameters | Persistence | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | ResultStatus | Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | Site_Url | Data | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | SourceFileExtension | Data | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | SourceFileName | Data | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | TimeGenerated | Start, Data, Persistence, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | UserAgent | Data | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| OfficeActivity | UserId | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft 365 connector (Exchange, SharePoint, Teams) | High | Not needed |
| SecurityAlert | AlertName | Overview, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | AlertSeverity | Overview, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | CompromisedEntity | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | Entities | Overview, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | ProductName | Overview | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | ProviderName | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | StartTime | Overview | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | SystemAlertId | Overview | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | Tactics | Overview | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityAlert | TimeGenerated | Start, Overview, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Sentinel and connected Defender products | High | Not needed |
| SecurityEvent | Account | Hosts, Credentials, Data, AI agents | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | Activity | Sweep and investigate, Drill-down (every hunting tab) | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | AuthenticationPackageName | Identity | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | CommandLine | Start, Hosts, Credentials, Data, AI agents, Visibility gaps | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | Computer | Start, Hosts, Credentials, Identity, Data, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | EventData | Credentials, Identity, Persistence | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | EventID | Start, Hosts, Credentials, Identity, Data, Persistence, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | IpAddress | Credentials, Identity, Sweep and investigate, Drill-down (every hunting tab) | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | LogonType | Identity | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | MemberName | Identity | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | MemberSid | Identity | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | NewProcessName | Hosts, Credentials, Data, AI agents | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | ObjectName | Credentials | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | ObjectServer | Credentials | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | ObjectType | Credentials | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | OperationType | Credentials | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | ParentProcessName | Hosts, Credentials, Data, AI agents | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | ProcessName | Credentials | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | Properties | Credentials | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | ServiceFileName | Persistence | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | ServiceName | Credentials, Persistence | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | Status | Identity | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | SubjectDomainName | Credentials, Identity, Persistence | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | SubjectLogonId | Credentials | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | Attributes | Credentials | Windows Security Events through Azure Monitor Agent. Events 4886, 4887 and 4888 are outside the Common set. | High | Not needed |
| SecurityEvent | Disposition | Credentials | Windows Security Events through Azure Monitor Agent. Events 4886, 4887 and 4888 are outside the Common set. | High | Not needed |
| SecurityEvent | Requester | Credentials | Windows Security Events through Azure Monitor Agent. Events 4886, 4887 and 4888 are outside the Common set. | High | Not needed |
| SecurityEvent | Subject | Credentials | Windows Security Events through Azure Monitor Agent. Events 4886, 4887 and 4888 are outside the Common set. | High | Not needed |
| SecurityEvent | SubjectUserName | Credentials, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | TargetUserName | Credentials, Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SecurityEvent | TimeGenerated | Start, Hosts, Credentials, Identity, Data, Persistence, AI agents, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Windows Security Events through Azure Monitor Agent | High | Not needed |
| SigninLogs | Agent | AI agents | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | AppDisplayName | Identity, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | AppId | AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | AuthenticationProtocol | Identity | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | IPAddress | AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Overview, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | Id | Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | OriginalTransferMethod | Identity | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | ResourceDisplayName | Identity, Persistence, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | ResultType | AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Overview, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | RiskEventTypes_V2 | Identity | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | RiskLevelDuringSignIn | Identity | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | SessionId | Data, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | TimeGenerated | Start, AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Overview, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | UniqueTokenIdentifier | Identity, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | UserAgent | Identity, Sweep and investigate | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | UserId | Overview, Identity, AI agents, Sweep and investigate, Drill-down (every hunting tab) | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| SigninLogs | UserPrincipalName | AI agents, Credentials, Data, Drill-down (every hunting tab), Identity, Overview, Persistence, Sweep and investigate | Microsoft Entra ID diagnostic setting: SignInLogs | High | Not needed |
| StorageBlobLogs | AccountName | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | AuthenticationType | Overview, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | CallerIpAddress | Azure, Credentials, Data, Drill-down (every hunting tab), Overview, Persistence, Sweep and investigate | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | Category | Start | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | ObjectKey | Credentials, Data, Drill-down (every hunting tab), Persistence, Sweep and investigate | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | OperationName | Credentials, Data, Drill-down (every hunting tab), Persistence, Sweep and investigate | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | RequestBodySize | Data, Persistence | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | RequesterAppId | Credentials, Data, Drill-down (every hunting tab), Overview, Persistence, Sweep and investigate | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | RequesterObjectId | Credentials, Data, Drill-down (every hunting tab), Overview, Persistence, Sweep and investigate | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | RequesterUpn | Credentials, Data, Drill-down (every hunting tab), Overview, Persistence, Sweep and investigate | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | ResponseBodySize | Data, Persistence | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | StatusCode | Credentials, Data, Persistence | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | StatusText | Sweep and investigate, Drill-down (every hunting tab) | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | TimeGenerated | Start, Azure, Credentials, Data, Drill-down (every hunting tab), Overview, Persistence, Sweep and investigate, Visibility gaps | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | UserAgentHeader | Data, Persistence | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageBlobLogs | _ResourceId | Start, Azure | Storage account blob service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | AccountName | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | AuthenticationType | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | CallerIpAddress | Azure, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | Category | Start | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | ObjectKey | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | OperationName | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | RequestBodySize | Data, Persistence | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | RequesterAppId | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | RequesterObjectId | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | RequesterUpn | Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | ResponseBodySize | Data, Persistence | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | StatusCode | Data, Persistence | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | StatusText | Sweep and investigate, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | TimeGenerated | Start, Azure, Data, Persistence, Sweep and investigate, Visibility gaps, Drill-down (every hunting tab) | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | UserAgentHeader | Data, Persistence | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| StorageFileLogs | _ResourceId | Start, Azure | Storage account file service diagnostic setting: StorageRead, StorageWrite, StorageDelete | High | Not needed |
| Syslog | Computer | Start, Hosts, Credentials, Data, AI agents | Azure Monitor Agent data collection rule: Syslog (Linux audit records forwarded to syslog) | High | Not needed |
| Syslog | ProcessName | Hosts | Azure Monitor Agent data collection rule: Syslog (Linux audit records forwarded to syslog) | High | Not needed |
| Syslog | SyslogMessage | Start, Hosts, Credentials, Data, AI agents | Azure Monitor Agent data collection rule: Syslog (Linux audit records forwarded to syslog) | High | Not needed |
| Syslog | TimeGenerated | Start, Hosts, Credentials, Data, AI agents | Azure Monitor Agent data collection rule: Syslog (Linux audit records forwarded to syslog) | High | Not needed |
| Usage | DataType | Start |  | High | Not needed |
| Usage | Quantity | Start |  | High | Not needed |
| Usage | TimeGenerated | Start |  | High | Not needed |
| W3CIISLog | Computer | Start, Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | TimeGenerated | Start, Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | cIP | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | csHost | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | csMethod | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | csUriQuery | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | csUriStem | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | csUserAgent | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | scBytes | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| W3CIISLog | scStatus | Overview, Web, Hosts, Credentials, Data, Persistence, Sweep and investigate, Drill-down (every hunting tab) | Azure Monitor Agent data collection rule: IIS logs | High | Not needed |
| {ConnectorTable} (default IgaConnectorAudit_CL) | TimeGenerated plus the three columns named in the connector parameters | Start, Identity, Visibility gaps | Your own ingestion of vendor audit logs | Low | You choose the table and column names. Read with column_ifexists |

## Tables per tab

| Tab | Tables read |
|---|---|
| Start | AADAgentRiskEvents, AADManagedIdentitySignInLogs, AADNonInteractiveUserSignInLogs, AADRiskyAgents, AADRiskyServicePrincipals, AADServicePrincipalRiskEvents, AADServicePrincipalSignInLogs, ADFActivityRun, ADFPipelineRun, ADFSSignInLogs, AGWAccessLogs, AKSAudit, AKSAuditAdmin, ASimDnsActivityLogs, AWSCloudTrail, AZFWApplicationRule, AZKVAuditLogs, AgentsInfo, AppServiceAuditLogs, AppServiceConsoleLogs, AppServiceHTTPLogs, AuditLogs, AzureActivity, AzureDevOpsAuditing, AzureDiagnostics, CommonSecurityLog, CopilotActivity, DeviceEvents, DeviceFileEvents, DeviceInfo, DeviceLogonEvents, DeviceNetworkEvents, DeviceProcessEvents, DeviceRegistryEvents, DnsEvents, Event, GCPAuditLogs, GitHubAuditLogPolling_CL, GitHubAuditLogsV2_CL, GitHubAuditLogsV3_CL, MicrosoftGraphActivityLogs, OAuthAppInfo, OfficeActivity, SecurityAlert, SecurityEvent, SigninLogs, StorageBlobLogs, StorageFileLogs, Syslog, Usage, W3CIISLog |
| Overview | AADServicePrincipalSignInLogs, AGWAccessLogs, AZKVAuditLogs, AppServiceHTTPLogs, AzureActivity, AzureDiagnostics, CommonSecurityLog, MicrosoftGraphActivityLogs, SecurityAlert, SigninLogs, StorageBlobLogs, W3CIISLog |
| Web | AGWAccessLogs, AppServiceHTTPLogs, AzureDiagnostics, CommonSecurityLog, W3CIISLog |
| Hosts | ADFActivityRun, ADFPipelineRun, AGWAccessLogs, AppServiceAuditLogs, AppServiceHTTPLogs, AzureActivity, AzureDiagnostics, CommonSecurityLog, DeviceEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceProcessEvents, Event, SecurityEvent, Syslog, W3CIISLog |
| Credentials | AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AGWAccessLogs, AWSCloudTrail, AZKVAuditLogs, AppServiceConsoleLogs, AppServiceHTTPLogs, AzureActivity, AzureDiagnostics, CommonSecurityLog, DeviceEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceProcessEvents, Event, SecurityEvent, SigninLogs, StorageBlobLogs, Syslog, W3CIISLog |
| Identity | AADManagedIdentitySignInLogs, AADNonInteractiveUserSignInLogs, AADRiskyServicePrincipals, AADServicePrincipalRiskEvents, AADServicePrincipalSignInLogs, ADFSSignInLogs, AuditLogs, AzureActivity, DeviceNetworkEvents, MicrosoftGraphActivityLogs, SecurityEvent, SigninLogs |
| Azure | AADServicePrincipalSignInLogs, AKSAudit, AKSAuditAdmin, AZKVAuditLogs, AzureActivity, AzureDevOpsAuditing, AzureDiagnostics, GitHubAuditLogPolling_CL, GitHubAuditLogsV2_CL, GitHubAuditLogsV3_CL, StorageBlobLogs, StorageFileLogs |
| AWS | AWSCloudTrail |
| GCP | GCPAuditLogs |
| Data | AADNonInteractiveUserSignInLogs, AGWAccessLogs, ASimDnsActivityLogs, AZFWApplicationRule, AppServiceHTTPLogs, AzureDiagnostics, CommonSecurityLog, DeviceEvents, DeviceNetworkEvents, DeviceProcessEvents, DnsEvents, Event, OfficeActivity, SecurityEvent, SigninLogs, StorageBlobLogs, StorageFileLogs, Syslog, W3CIISLog |
| Persistence | AADManagedIdentitySignInLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AGWAccessLogs, AZKVAuditLogs, AppServiceHTTPLogs, AuditLogs, AzureActivity, AzureDiagnostics, CommonSecurityLog, DeviceEvents, DeviceFileEvents, DeviceProcessEvents, DeviceRegistryEvents, Event, MicrosoftGraphActivityLogs, OAuthAppInfo, OfficeActivity, SecurityEvent, SigninLogs, StorageBlobLogs, StorageFileLogs, W3CIISLog |
| AI agents | AADAgentRiskEvents, AADManagedIdentitySignInLogs, AADNonInteractiveUserSignInLogs, AADRiskyAgents, AADServicePrincipalSignInLogs, ASimDnsActivityLogs, AZFWApplicationRule, AgentsInfo, AuditLogs, AzureActivity, AzureDiagnostics, CommonSecurityLog, CopilotActivity, DeviceFileEvents, DeviceInfo, DeviceNetworkEvents, DeviceProcessEvents, DnsEvents, Event, SecurityEvent, SigninLogs, Syslog |
| Sweep and investigate | AADManagedIdentitySignInLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, ADFSSignInLogs, AGWAccessLogs, AWSCloudTrail, AZKVAuditLogs, AppServiceAuditLogs, AppServiceHTTPLogs, AuditLogs, AzureActivity, AzureDiagnostics, CommonSecurityLog, DeviceFileEvents, DeviceLogonEvents, DeviceNetworkEvents, DeviceProcessEvents, DnsEvents, Event, MicrosoftGraphActivityLogs, OfficeActivity, SecurityAlert, SecurityEvent, SigninLogs, StorageBlobLogs, StorageFileLogs, W3CIISLog |
| Visibility gaps | AADManagedIdentitySignInLogs, ADFPipelineRun, AKSAudit, AKSAuditAdmin, ASimDnsActivityLogs, AZFWApplicationRule, AZKVAuditLogs, AppServiceHTTPLogs, AzureDevOpsAuditing, AzureDiagnostics, DeviceProcessEvents, DnsEvents, Event, GitHubAuditLogPolling_CL, GitHubAuditLogsV2_CL, GitHubAuditLogsV3_CL, MicrosoftGraphActivityLogs, OfficeActivity, SecurityEvent, StorageBlobLogs, StorageFileLogs |
| Drill-down (every hunting tab) | AADManagedIdentitySignInLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, ADFSSignInLogs, AGWAccessLogs, AWSCloudTrail, AZKVAuditLogs, AppServiceAuditLogs, AppServiceHTTPLogs, AuditLogs, AzureActivity, AzureDiagnostics, CommonSecurityLog, DeviceLogonEvents, DeviceNetworkEvents, DeviceProcessEvents, DnsEvents, MicrosoftGraphActivityLogs, OfficeActivity, SecurityAlert, SecurityEvent, SigninLogs, StorageBlobLogs, StorageFileLogs, W3CIISLog |

## Values and formats the queries rely on

Column names are only part of the risk. These are the operation names, literal values and parsing assumptions inside the queries, with the confidence for each and what to check.

| Source | Assumption | Confidence | Basis and what to check |
|---|---|---|---|
| AzureActivity | OperationNameValue strings for Compute run command and extensions, Storage listKeys, listAccountSas, listServiceSas and regenerateKey, AKS credential listing, Key Vault access policies, Authorization role assignments and definitions, Insights diagnostic settings, Automation runbooks and jobs, Resources deployments validate, disk and snapshot beginGetAccess | High | Confirmed on the Azure resource provider operations reference. Matched with has, which is case-insensitive, because casing varies in the log. |
| AzureActivity | OperationNameValue strings for network security groups, firewall policies, Data Factory, Logic Apps, App Service publishing and settings, AI services, Machine Learning and SQL firewall rules | Medium | Standard provider operation names, not re-read from the reference during this build. Check with: AzureActivity \| summarize count() by OperationNameValue. |
| AzureActivity | Claims JSON keys appid, uti and the objectidentifier claim; role definition and principal IDs and storage key names read from Properties | Medium | appid, uti and the objectidentifier claim are in the documented activity log sample. The request body is only present on some events; the tiles say "not recorded" when it is missing. |
| AzureDiagnostics | Category values FrontDoorAccessLog, FrontdoorAccessLog (classic), ApplicationGatewayAccessLog; ResourceProvider MICROSOFT.KEYVAULT and MICROSOFT.COGNITIVESERVICES | Medium | Front Door categories and the AI services provider literal are documented. The Application Gateway category string was not shown on the pages read. The Start tab lists the categories present. |
| AzureDiagnostics / AZKVAuditLogs | Key Vault OperationName values (SecretGet, SecretList, KeyGet, CertificateGet, backup and unwrap operations) | High | Listed in the Key Vault logging article. |
| AuditLogs | OperationName strings for credentials, roles, PIM, users, guests, consent, owners, deletions and disables | High | Read from the Microsoft Entra audit activity reference. "Certificates and secrets management" is matched as a phrase because the dash before it differs between sources. |
| AuditLogs | Federated credential change detected as "Update application" with the modified property FederatedIdentityCredentials; credential key IDs read from the KeyDescription property (KeyIdentifier=...); service principal disable read as AccountEnabled false | Low | Not documented by Microsoft. Taken from community detections. A mismatch produces "no matching audit event", which the tile already labels as unknown. |
| SigninLogs and service principal tables | AuthenticationProtocol value deviceCode; OriginalTransferMethod value deviceCodeFlow; ResultType codes 7000215, 7000222, 700027, 700016, 7000112, 7000218, 50126, 50053, 50034, 53003 | High | deviceCode and the error codes are documented. deviceCodeFlow is the documented Graph value for the transfer method; not re-read during this build. |
| Sign-in tables | Agent column sub-fields agentType and parentAppId, and the values used to exclude non-agent sign-ins | Low | The column is documented; the value names are not. The AI agents tab says so. |
| OfficeActivity | App-only SharePoint access recognized by UserId containing app@sharepoint and by AppAccessContext.ClientAppId; session ID read from AppAccessContext.AADSessionId; MailAccessType read from OperationProperties | Medium | AppAccessContext is documented as a dynamic column without sub-fields. The sub-field names and the app@sharepoint marker come from the Microsoft 365 audit schema and community queries. |
| StorageBlobLogs / StorageFileLogs | AuthenticationType matched on the terms AccountKey, SAS, Key, DelegationSas; OperationName values GetBlob, PutBlob, PutBlockList, DeleteBlob, ListBlobs, GetFile | Medium | Two different value lists are documented for the authentication type, so the match is on terms that cover both. Operation names are documented. |
| DeviceEvents | ActionType values OpenProcessApiCall, ScheduledTaskCreated, UserAccountCreated | Medium | ServiceInstalled is documented. The others are widely used in community and Microsoft-authored queries but are not in the published reference. |
| DeviceFileEvents / DeviceNetworkEvents | ActionType values FileCreated, FileModified, FileRenamed; RemoteIP 169.254.169.254 for the instance metadata address | Medium | Used widely; only partly listed in the published reference. |
| SecurityEvent | Event 4662 Properties GUIDs for directory replication; AD FS key container read (property GUID 8d3bca50-..., object type GUID 5cb41ed0-...) | High | Replication GUIDs are on the Active Directory schema pages. The AD FS pattern follows a Microsoft-authored Sentinel analytics rule. |
| SecurityEvent | Fields read from the EventData XML with a regular expression: TicketEncryptionType (4769), AttributeLDAPDisplayName, ObjectDN, ObjectClass, AttributeValue (5136), TaskName (4698) | Medium | These are not table columns. The extraction assumes the standard <Data Name="..."> layout and that EventData is collected. |
| Event (Sysmon) | Sysmon fields Image, CommandLine, ParentImage, ParentCommandLine, User, Hashes (event 1), SourceImage, TargetImage, GrantedAccess, SourceUser (event 10), QueryName (event 22) read from EventData | Medium | Standard Sysmon field names. Filter is Source == "Microsoft-Windows-Sysmon", as in the Microsoft Sentinel Sysmon parser. |
| Syslog | Linux audit SYSCALL records for execve (syscall=59 or SYSCALL=execve) with comm, exe, uid or UID, ppid; EXECVE records with a0, a1 and further arguments as readable text | Low | Depends on auditd rules, the syslog plugin and the log format. No parent process name is available, so parent-based tiles match on the service account. Arguments that auditd hex-encodes are not matched by the command-line tiles. |
| AppServiceHTTPLogs | Requests to the SCM (Kudu) site are present with CsHost containing "scm" | Low | No Microsoft statement found either way. Confirm with a known deployment before relying on an empty tile. |
| CommonSecurityLog | Inbound web records identified by DeviceVendor or DeviceProduct terms; HTTP status read from EventOutcome | Low | CEF has no standard HTTP status field. Map your product in the "CEF web sources" parameter and check that EventOutcome carries the status. |
| Azure Resource Graph | Storage and Key Vault property paths (allowSharedKeyAccess, keyCreationTime, publicNetworkAccess, networkAcls.defaultAction, enableSoftDelete, enablePurgeProtection, enableRbacAuthorization) | Medium | Property names come from the resource provider schema. Whether each is populated in Resource Graph for every account was not verified. |
| Azure Resource Manager | Diagnostic settings read for one resource through the diagnosticSettings endpoint (api-version 2021-05-01-preview) | Medium | Standard endpoint. The workbook ARM data source layout was written from the documented format and not run. |
| AKSAudit and AKSAuditAdmin | The columns are documented (Verb, ObjectRef, User, SourceIps, RequestObject, RequestUri, ResponseStatus, Level, AuditId). The keys read inside the dynamic columns are not: ObjectRef.resource, ObjectRef.namespace, ObjectRef.name, User.username, SourceIps[0], ResponseStatus.code, RequestObject.spec.volumes (and spec.template.spec.volumes and spec.jobTemplate.spec.template.spec.volumes), volumes[].hostPath.path. For secret reads the resource, namespace and name are taken from RequestUri paths of the core API (/api/v1/namespaces/NAMESPACE/secrets, /api/v1/secrets) | Medium | Keys follow the Kubernetes audit event format. Check a known pod create in your workspace. RequestObject is present only at the Request and RequestResponse audit levels, and may be the text "skipped-too-big-size-object". The Learn page says ObjectRef does not apply to list requests, which is why the secret reads use RequestUri. |
| AKSAudit and AKSAuditAdmin | Cluster component user names that the Kubernetes system identities pattern leaves out: system:node:, system:kube-, system:apiserver, system:serviceaccount:kube-system:, aksService, masterclient, nodeclient | Low | The system: prefixes follow Kubernetes naming. The AKS component names were not confirmed against a cluster: check the User.username values of kube-system activity in your workspace and adjust the pattern. Workload service accounts (system:serviceaccount:namespace:name) are not matched, on purpose. |
| GitHubAuditLogsV2_CL, GitHubAuditLogsV3_CL and GitHubAuditLogPolling_CL | Action values containing secret_scanning_alert and register_self_hosted_runner; the runner name, actor, organization, repository and actor address read from RunnerName, Actor, Org, Repo and ActorIp (V2 and V3) or from the parser names action_s, actor_s, org_s, repo_s and created_at_d (polling table); event time from CreatedAt in milliseconds | High (solution definition); two polling columns Low | Column names and the event time rule verified against the Microsoft Sentinel GitHub solution (table definitions for V2 and V3, parser GitHubAuditData), not against the Azure Monitor table reference. runner_name_s and actor_ip_s on the polling table are not in the parser and are unverified. Whether the connector records the runner name for register_self_hosted_runner events in your organization is not confirmed. |
| AWSCloudTrail | ErrorCode values Client.DryRunOperation and Client.UnauthorizedOperation (exact); denied identity pool calls by error code family (AccessDenied, Unauthorized, AuthorizationError); a Cognito identity pool session recognised by CognitoIdentityCredentials in the identity ARN; anonymous S3 callers recognised by UserIdentityType AWSAccount with the account anonymous; bucketName and key read from RequestParameters text; ManagementEvent to separate management from data events | Medium | Standard CloudTrail values. The identity type and account for anonymous S3 requests, and the S3 request parameter names, are only present in data events. The error code families were chosen because the whole-word form of the public rule misses AccessDeniedException and Client.UnauthorizedOperation. |
| DeviceProcessEvents, SecurityEvent, Event, Syslog | Encoder terms, secret source terms and security software terms are matched in the command line as whole terms (the has family); wallet terms are matched as whole terms too, and a term that starts with wallet, mnemonic or xprv is matched as well (an entry joined to other words by an underscore, hyphen or dot is found; a name that only contains an entry in the middle is not); the bounded download and reachability loop patterns are matched by regular expression | Medium | Lists come from a public detection pack and a public blog post. Whole-term entries do not match inside a longer word: add the exact names you use. A workflow step that runs from a script file shows only the file name. |
| CommonSecurityLog | Outbound proxy records carry the client string in RequestClientApplication; inbound WAF records are left out through the CEF web sources list | Low | Many proxies do not record the client string. Check that the field is filled before relying on an empty result. |

## Schema verification notes that shaped the queries

- **No RequestId on service principal sign-ins.** The token trace uses `UniqueTokenIdentifier`, which is the documented match for the `uti` claim in AzureActivity and for `SignInActivityId` in MicrosoftGraphActivityLogs.
- **No Front Door resource-specific table.** The table reference lists no AFDAccessLog table; Front Door access logs are read from AzureDiagnostics only.
- **Diagnostic settings are not in Azure Resource Graph.** The Start tab shows the resource inventory from Resource Graph, the resources that sent logs in the range from the workspace, and the diagnostic settings of one selected resource through Azure Resource Manager.
- **Advanced hunting only tables are not used.** EntraIdSpnSignInEvents and similar advanced-hunting tables are not queried. CloudAppEvents is a Sentinel table from the Defender for Cloud Apps connector, not an advanced-hunting-only table, and this workbook still does not read it. A published vendor hunt for bulk Key Vault reads was re-expressed over AzureDiagnostics and AZKVAuditLogs.
- **Several Windows event fields are not SecurityEvent columns.** TicketEncryptionType, the 5136 attribute fields and the 4698 task name are read from the EventData XML. T3-14 requires SecurityEvent 4769, which is outside the Sentinel Common Security Events set. T3-18 requires 4886, 4887 and 4888, which are also outside that set. Collect them with a custom or All Events collection on the domain controllers and certificate authorities.
- **DeviceEvents has no documented LsassAccess action type.** The LSASS tile uses OpenProcessApiCall on lsass.exe and Sysmon event 10.
- **Log Analytics Device tables use TimeGenerated.** Timestamp is not used anywhere.

## Version 6.5 notes

T3-18 reads SecurityEvent 4886, 4887 and 4888. The columns added for that tile are Requester, Subject, Attributes and Disposition. RequestId is on those events and is not read. Event 4769, required by T3-14, and events 4886 to 4888 are outside the Sentinel Common Security Events set.

FP-26 reads AGWFirewallLogs and AGWAccessLogs. The firewall columns are Action, ClientIp, Hostname, Message, RequestUri, RuleId, RuleSetType, TimeGenerated and TransactionId. T2-19 reads NTANetAnalytics. T4-20 also reads AADRiskyUsers and AADUserRiskEvents. DNSQueryLogs is read beside DnsEvents and ASimDnsActivityLogs. T0-01 also probes AADProvisioningLogs, IdentityDirectoryEvents, IdentityLogonEvents and IdentityQueryEvents.

CloudAppEvents is a Sentinel table, not an advanced-hunting-only table. The workbook still does not query it.

## Version 6.4 notes

T3-17 reads exact decoy names from AzureDiagnostics (Key Vault category), AZKVAuditLogs, AWSCloudTrail, StorageBlobLogs, SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs and AzureActivity. The Credentials row above includes the four tables that tab did not read before: AWSCloudTrail, StorageBlobLogs, SigninLogs and AADNonInteractiveUserSignInLogs. Column rows for the fields T3-17 reads now list Credentials where that row already existed.

FP-12, FP-09 and FP-07 still read the same web tables. FP-12 matches the unsigned-token marker with indexof. FP-09 classifies a specific tool marker before the second-signal list. FP-07 treats the ffuf product string as a scanner client.

T11-05 and T11-07 still read AWSCloudTrail management events. T11-05 adds a 6-error, 3-API probe bar and a 10-minute denied-call pattern (8 APIs or 3 services). T11-07 adds IAM user credential and policy grants from a public address. T10-13 still reads DeviceProcessEvents. Its command-line list adds linpeas, ligolo and bloodhound, and its agent CLI list adds aider.
