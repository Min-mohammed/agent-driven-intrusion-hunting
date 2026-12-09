#!/usr/bin/env python3
"""Option A local Kusto Emulator replay and verification harness for Sentinel workbooks.

Loads exported Sentinel Log Analytics (law-mizan-soc) and Defender XDR (defender-xdr/hunting)
JSONL(.gz) files into a local Azure Data Explorer Kusto Emulator container (kustainer-linux)
with exact native table names and original timestamps, then runs all Logs .kql queries from
the workbook and reports compilation errors and detection hits.

Zero external Python dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import gzip
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any


DEFAULT_ENDPOINT = "http://127.0.0.1:8080"
DEFAULT_DB = "NetDefaultDB"
DEFAULT_STAGING = pathlib.Path.home() / ".kusto-replay-data" / "staging"

# Explicit Kusto types for non-string columns used by workbook queries.
COLUMN_TYPE_OVERRIDES: dict[str, str] = {
    "TimeGenerated": "datetime",
    "Timestamp": "datetime",
    "ActivityDateTime": "datetime",
    "DetectedDateTime": "datetime",
    "RiskLastUpdatedDateTime": "datetime",
    "RiskLastModifiedDateTime": "datetime",
    "LastUpdatedDateTime": "datetime",
    "FlowStartTime": "datetime",
    "FlowEndTime": "datetime",
    "FlowIntervalStartTime": "datetime",
    "FlowIntervalEndTime": "datetime",
    "Start": "datetime",
    "End": "datetime",
    "StartTime": "datetime",
    "EndTime": "datetime",
    "CreatedAt": "datetime",
    "CreatedDateTime": "datetime",
    "_DTTimestamp": "datetime",
    "EventID": "int",
    "HttpStatus": "int",
    "HttpStatusCode": "int",
    "StatusCode": "int",
    "ResponseCode": "int",
    "DestinationPort": "int",
    "RemotePort": "int",
    "LocalPort": "int",
    "DestPort": "int",
    "ClientPort": "int",
    "SourcePort": "int",
    "ProcessId": "long",
    "InitiatingProcessId": "long",
    "InitiatingProcessParentId": "long",
    "SentBytes": "long",
    "ReceivedBytes": "long",
    "ScBytes": "long",
    "BytesSrcToDest": "long",
    "BytesDestToSrc": "long",
    "AllowedInFlows": "long",
    "AllowedOutFlows": "long",
    "DeniedInFlows": "long",
    "DeniedOutFlows": "long",
    "CompletedFlows": "long",
    "ResponseSize": "long",
    "ResponseSizeBytes": "long",
    "RequestBodySize": "long",
    "ResponseBodySize": "long",
    "FileSize": "long",
    "TimeTaken": "long",
    "Quantity": "real",
    "ManagementEvent": "bool",
    "IsInteractive": "bool",
    "IsInternetFacing": "bool",
    "IsBillable": "bool",
    "AccountEnabled": "bool",
    "IsDeleted": "bool",
    "IsProcessing": "bool",
    "Identity": "dynamic",
    "AdditionalDetails": "dynamic",
    "AdditionalFields": "dynamic",
    "AdditionalInfo": "dynamic",
    "InitiatedBy": "dynamic",
    "TargetResources": "dynamic",
    "LocationDetails": "dynamic",
    "Location": "dynamic",
    "DeviceDetail": "dynamic",
    "Status": "dynamic",
    "ConditionalAccessPolicies": "dynamic",
    "RiskEventTypes_V2": "dynamic",
    "Entities": "dynamic",
    "ExtendedProperties": "dynamic",
    "Privileges": "dynamic",
    "Permissions": "dynamic",
    "Owners": "dynamic",
    "Tools": "dynamic",
    "McpServers": "dynamic",
    "RequestObject": "dynamic",
    "ObjectRef": "dynamic",
    "User": "dynamic",
    "Properties": "dynamic",
    "Claims": "string",
    "AuditData": "string",
}

# Table-specific type overrides when two tables share a column name with different types.
TABLE_COLUMN_OVERRIDES: dict[tuple[str, str], str] = {
    ("W3CIISLog", "scStatus"): "string",
    ("W3CIISLog", "scBytes"): "long",
    ("AppServiceHTTPLogs", "ScStatus"): "int",
    ("AppServiceHTTPLogs", "ScBytes"): "long",
    ("StorageBlobLogs", "StatusCode"): "string",
    ("StorageFileLogs", "StatusCode"): "string",
    ("AzureDiagnostics", "httpStatus_d"): "real",
    ("AzureDiagnostics", "httpStatusCode_d"): "real",
    ("AzureDiagnostics", "sentBytes_d"): "real",
    ("AzureDiagnostics", "responseBytes_d"): "real",
    ("AzureActivity", "Properties"): "string",
    ("SecurityAlert", "Entities"): "string",
    ("SecurityAlert", "ExtendedProperties"): "string",
    ("SecurityAlert", "Status"): "string",
    ("OfficeActivity", "Parameters"): "string",
    ("AWSCloudTrail", "RequestParameters"): "string",
    ("AWSCloudTrail", "ResponseElements"): "string",
    ("GCPAuditLogs", "Request"): "dynamic",
    ("GCPAuditLogs", "Response"): "dynamic",
    ("GCPAuditLogs", "AuthenticationInfo"): "dynamic",
    ("GCPAuditLogs", "AuthorizationInfo"): "dynamic",
    ("GCPAuditLogs", "RequestMetadata"): "dynamic",
    ("GCPAuditLogs", "Status"): "dynamic",
    ("GCPAuditLogs", "Resource"): "dynamic",
    ("DeviceEvents", "AdditionalFields"): "string",
    ("DeviceProcessEvents", "AdditionalFields"): "string",
    ("DeviceFileEvents", "AdditionalFields"): "string",
    ("DeviceNetworkEvents", "AdditionalFields"): "string",
    ("DeviceRegistryEvents", "AdditionalFields"): "string",
    ("DeviceLogonEvents", "AdditionalFields"): "string",
    ("AuditLogs", "Identity"): "string",
    ("SigninLogs", "Identity"): "string",
    ("AADNonInteractiveUserSignInLogs", "Identity"): "string",
    ("AADServicePrincipalSignInLogs", "Identity"): "string",
    ("AADManagedIdentitySignInLogs", "Identity"): "string",
    ("AADRiskyServicePrincipals", "AccountEnabled"): "bool",
    ("OAuthAppInfo", "Permissions"): "dynamic",
    ("AgentsInfo", "Permissions"): "dynamic",
    ("AgentsInfo", "Owners"): "dynamic",
    ("AgentsInfo", "SharedWith"): "dynamic",
    ("AgentsInfo", "McpServers"): "dynamic",
    ("AgentsInfo", "DeclaredTools"): "dynamic",
    ("AgentsInfo", "DeclaredDataSources"): "dynamic",
    ("AgentsInfo", "ToolsAuthenticationType"): "dynamic",
    ("AADRiskyAgents", "IsEnabled"): "bool",
    ("AADRiskyAgents", "IsDeleted"): "bool",
    ("Watchlist", "SearchKey"): "string",
    ("Watchlist", "WatchlistAlias"): "string",
    ("Watchlist", "_DTItemType"): "string",
    ("Watchlist", "_DTItemId"): "string",
    ("Watchlist", "_DTItemStatus"): "string",
    ("Watchlist", "_DTTimestamp"): "datetime",
    ("Usage", "DataType"): "string",
    ("Usage", "Quantity"): "real",
    ("Usage", "IsBillable"): "bool",
    ("Usage", "TimeGenerated"): "datetime",
}

# Extra columns needed by queries beyond COVERAGE_MATRIX.md or for new tables.
EXTRA_TABLE_COLUMNS: dict[str, list[str]] = {
    "Watchlist": ["TimeGenerated", "WatchlistAlias", "_DTItemType", "_DTItemId", "_DTItemStatus", "_DTTimestamp", "SearchKey"],
    "Usage": ["TimeGenerated", "DataType", "Quantity", "IsBillable"],
    "CustomConnector_CL": ["TimeGenerated", "RawData"],
    "AGWFirewallLogs": ["TimeGenerated", "Action", "ClientIp", "Hostname", "RequestUri", "RuleId", "RuleSetType", "RuleSetVersion", "Message", "TransactionId", "_ResourceId"],
    "DNSQueryLogs": ["TimeGenerated", "QueryName", "QueryType", "SourceIpAddress", "ResponseCode", "VirtualNetworkId", "_ResourceId"],
    "NTANetAnalytics": ["TimeGenerated", "SrcIp", "DestIp", "DestPort", "SrcSubnet", "DestSubnet", "SrcVm", "DestVm", "FlowStatus", "FlowType", "FlowStartTime", "AllowedOutFlows", "DeniedOutFlows", "BytesSrcToDest", "L4Protocol"],
    "AADRiskyUsers": ["TimeGenerated", "Id", "UserPrincipalName", "UserDisplayName", "RiskLevel", "RiskState", "RiskDetail", "RiskLastUpdatedDateTime"],
    "AADUserRiskEvents": ["TimeGenerated", "Id", "UserPrincipalName", "UserDisplayName", "UserId", "RiskLevel", "RiskState", "RiskDetail", "RiskEventType", "IpAddress", "DetectionTimingType", "AdditionalInfo", "DetectedDateTime", "ActivityDateTime"],
    "SecurityEvent": ["TimeGenerated", "Computer", "EventID", "Requester", "RequestId", "Subject", "Attributes", "Disposition", "Account", "TargetUserName", "SubjectUserName", "IpAddress", "CommandLine", "NewProcessName", "ParentProcessName", "EventData", "Activity", "TargetAccount", "SubjectAccount", "ServiceName", "TicketEncryptionType", "Status", "SubStatus", "ObjectName", "ObjectType", "Properties", "AccessMask", "LogonType", "AuthenticationPackageName", "WorkstationName", "TargetDomainName", "SubjectDomainName", "MemberName", "TargetSid", "SubjectUserSid"],
    "IdentityQueryEvents": ["TimeGenerated", "ActionType", "DeviceName", "IPAddress", "AccountUpn", "QueryTarget", "QueryType"],
    "IdentityDirectoryEvents": ["TimeGenerated", "ActionType", "DeviceName", "IPAddress", "AccountUpn", "TargetAccountUpn", "Application", "AdditionalFields"],
    "IdentityLogonEvents": ["TimeGenerated", "ActionType", "DeviceName", "IPAddress", "AccountUpn", "LogonType", "Protocol", "FailureReason"],
    "AgentsInfo": ["TimeGenerated", "AgentId", "Name", "Platform", "EntraAgentID", "PublishedStatus", "LifecycleStatus", "Model", "Owners", "SharedWith", "McpServers", "DeclaredTools", "Permissions", "DeclaredDataSources", "ToolsAuthenticationType", "CreatedDateTime", "LastUpdatedDateTime"],
    "AADRiskyAgents": ["TimeGenerated", "Id", "AgentDisplayName", "IdentityType", "RiskLevel", "RiskState", "RiskDetail", "RiskLastModifiedDateTime", "IsEnabled", "IsDeleted"],
    "AADAgentRiskEvents": ["TimeGenerated", "Id", "AgentDisplayName", "AgentId", "IdentityType", "RiskLevel", "RiskState", "RiskDetail", "RiskEventType", "RiskEvidence", "AdditionalInfo", "DetectedDateTime"],
    "AADProvisioningLogs": ["TimeGenerated", "Action", "JobId", "Result", "ServicePrincipal", "SourceIdentity", "TargetIdentity"],
}


class KustoClient:
    def __init__(self, endpoint: str = DEFAULT_ENDPOINT, db: str = DEFAULT_DB):
        self.endpoint = endpoint.rstrip("/")
        self.db = db

    def _post(self, path: str, csl: str, timeout: int = 120) -> dict[str, Any]:
        body = json.dumps({"db": self.db, "csl": csl}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.endpoint}{path}",
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {err_body[:600]}") from exc

    def mgmt(self, csl: str, timeout: int = 120) -> dict[str, Any]:
        return self._post("/v1/rest/mgmt", csl, timeout=timeout)

    def query(self, csl: str, timeout: int = 120) -> tuple[list[str], list[list[Any]]]:
        res = self._post("/v1/rest/query", csl, timeout=timeout)
        tables = res.get("Tables", [])
        if not tables:
            return [], []
        t0 = tables[0]
        cols = [c["ColumnName"] for c in t0.get("Columns", [])]
        rows = t0.get("Rows", [])
        return cols, rows


def infer_col_type(table: str, col: str, sample_val: Any = None) -> str:
    if (table, col) in TABLE_COLUMN_OVERRIDES:
        return TABLE_COLUMN_OVERRIDES[(table, col)]
    if col in COLUMN_TYPE_OVERRIDES:
        return COLUMN_TYPE_OVERRIDES[col]
    if col.endswith("_d"):
        return "real"
    if col.endswith("_b"):
        return "bool"
    if col.endswith("_t"):
        return "datetime"
    if isinstance(sample_val, bool):
        return "bool"
    if isinstance(sample_val, int):
        return "long"
    if isinstance(sample_val, float):
        return "real"
    if isinstance(sample_val, (dict, list)):
        return "dynamic"
    return "string"


def parse_coverage_matrix(repo: pathlib.Path) -> dict[str, dict[str, str]]:
    schemas: dict[str, dict[str, str]] = {}
    cm = repo / "COVERAGE_MATRIX.md"
    if cm.exists():
        for line in cm.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\|\s*`?([A-Za-z][A-Za-z0-9_]+)`?\s*\|\s*`?([A-Za-z_][A-Za-z0-9_.]*)`?\s*\|", line)
            if not m:
                continue
            tbl, col = m.group(1), m.group(2)
            if tbl in ("Table", "Source", "Tab", "Check"):
                continue
            top_col = col.split(".")[0]
            schemas.setdefault(tbl, {"TimeGenerated": "datetime"})
            schemas[tbl][top_col] = infer_col_type(tbl, top_col)
    for tbl, cols in EXTRA_TABLE_COLUMNS.items():
        schemas.setdefault(tbl, {"TimeGenerated": "datetime"})
        for c in cols:
            schemas[tbl][c] = infer_col_type(tbl, c)
    return schemas


SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SAFE_TABLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def create_all_stub_tables(client: KustoClient, schemas: dict[str, dict[str, str]]) -> None:
    for tbl, cols in sorted(schemas.items()):
        if not SAFE_TABLE_RE.match(tbl):
            raise ValueError(f"Unsafe table identifier: {tbl!r}")
        safe_cols = [(c, t) for c, t in sorted(cols.items()) if SAFE_IDENT_RE.match(c)]
        col_defs = ", ".join(f"{c}:{t}" for c, t in safe_cols)
        client.mgmt(f".create-merge table {tbl} ({col_defs})")


def ingest_jsonl_file(
    client: KustoClient,
    src_path: pathlib.Path,
    table_name: str,
    base_schema: dict[str, str],
    staging_dir: pathlib.Path,
    container_staging: str = "/kustodata/staging",
    clear_first: bool = True,
) -> int:
    if not SAFE_TABLE_RE.match(table_name):
        raise ValueError(f"Unsafe table identifier: {table_name!r}")
    staging_dir.mkdir(parents=True, exist_ok=True)
    staged_file = staging_dir / f"{table_name}.jsonl"

    opener = gzip.open if src_path.suffix == ".gz" else open
    inferred: dict[str, str] = {k: v for k, v in base_schema.items() if SAFE_IDENT_RE.match(k)}
    inferred.setdefault("TimeGenerated", "datetime")

    row_count = 0
    with opener(src_path, "rt", encoding="utf-8", errors="replace") as fin, open(staged_file, "wt", encoding="utf-8") as fout:
        for raw_line in fin:
            line = raw_line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if "TimeGenerated" not in obj and "Timestamp" in obj:
                obj["TimeGenerated"] = obj["Timestamp"]
            if row_count < 200:
                for k, v in obj.items():
                    if k not in inferred and v is not None and SAFE_IDENT_RE.match(k):
                        inferred[k] = infer_col_type(table_name, k, v)
            fout.write(json.dumps(obj, separators=(",", ":")) + "\n")
            row_count += 1

    col_defs = ", ".join(f"{c}:{t}" for c, t in sorted(inferred.items()))
    client.mgmt(f".create-merge table {table_name} ({col_defs})")
    if clear_first:
        client.mgmt(f".clear table {table_name} data")
    if row_count > 0:
        client.mgmt(f".ingest into table {table_name} ('{container_staging}/{table_name}.jsonl') with (format='json')", timeout=600)
    try:
        staged_file.unlink()
    except OSError:
        pass
    return row_count


def load_dataset_dir(client: KustoClient, data_dir: pathlib.Path, schemas: dict[str, dict[str, str]], staging_dir: pathlib.Path) -> dict[str, int]:
    """Ingest all table JSONL(.gz) files from Azure Logs/law-mizan-soc and defender-xdr/hunting."""
    counts: dict[str, int] = {}
    search_dirs = [
        data_dir / "law-mizan-soc",
        data_dir / "defender-xdr" / "hunting",
    ]
    if not any(d.exists() for d in search_dirs):
        search_dirs = [data_dir]

    for folder in search_dirs:
        if not folder.exists():
            continue
        for f in sorted(folder.iterdir()):
            if not (f.name.endswith(".jsonl.gz") or f.name.endswith(".jsonl")):
                continue
            tbl = f.name[:-9] if f.name.endswith(".jsonl.gz") else f.name[:-6]
            if not re.match(r"^[A-Za-z][A-Za-z0-9_]*$", tbl):
                continue
            t0 = time.time()
            n = ingest_jsonl_file(client, f, tbl, schemas.get(tbl, {}), staging_dir, clear_first=(tbl not in counts))
            counts[tbl] = counts.get(tbl, 0) + n
            print(f"  loaded {tbl:38s} rows={n:>9d}  ({time.time() - t0:.1f}s)")
    return counts


def seed_smoke_data(client: KustoClient, schemas: dict[str, dict[str, str]], staging_dir: pathlib.Path) -> dict[str, int]:
    """Seed synthetic COPPERFINCH / TEST-NET events covering v6.4 and v6.5 detections."""
    ts = "2026-12-06T19:15:00Z"
    jwt_tok = "eyJ" + "hbGciOiJub25lIn0.e30."
    fixtures: dict[str, list[dict[str, Any]]] = {
        "AGWAccessLogs": [
            {"TimeGenerated": ts, "ClientIp": "203.0.113.10", "OriginalHost": "portal.copperfinch.example", "Host": "portal.copperfinch.example", "RequestUri": f"/api/admin?token={jwt_tok}", "OriginalRequestUriWithArgs": f"/api/admin?token={jwt_tok}", "RequestQuery": f"token={jwt_tok}", "HttpMethod": "GET", "HttpStatus": 200, "SentBytes": 4096, "UserAgent": "artex-pentest/1.0", "_ResourceId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw1", "TransactionId": "tx-waf-001"},
            {"TimeGenerated": ts, "ClientIp": "203.0.113.10", "OriginalHost": "portal.copperfinch.example", "Host": "portal.copperfinch.example", "RequestUri": "/health", "OriginalRequestUriWithArgs": "/health?x=notvalidb64", "RequestQuery": "x=notvalidb64", "HttpMethod": "GET", "HttpStatus": 200, "SentBytes": 512, "UserAgent": "Fuzz Faster U Fool v2.1.0", "_ResourceId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw1", "TransactionId": "tx-waf-002"},
        ],
        "AGWFirewallLogs": [
            {"TimeGenerated": ts, "Action": "Matched", "ClientIp": "203.0.113.10", "Hostname": "portal.copperfinch.example", "RequestUri": "/api/admin", "RuleId": "942100", "RuleSetType": "OWASP", "RuleSetVersion": "3.2", "Message": "SQL Injection Attack Detected", "TransactionId": "tx-waf-001", "_ResourceId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw1"},
            {"TimeGenerated": ts, "Action": "Detected", "ClientIp": "203.0.113.10", "Hostname": "portal.copperfinch.example", "RequestUri": "/api/admin", "RuleId": "949110", "RuleSetType": "OWASP", "RuleSetVersion": "3.2", "Message": "Inbound Anomaly Score Exceeded", "TransactionId": "tx-waf-001", "_ResourceId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw1"},
            {"TimeGenerated": ts, "Action": "Matched", "ClientIp": "203.0.113.10", "Hostname": "portal.copperfinch.example", "RequestUri": "/health", "RuleId": "932160", "RuleSetType": "OWASP", "RuleSetVersion": "3.2", "Message": "Remote Command Execution", "TransactionId": "tx-waf-002", "_ResourceId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw1"},
        ],
        "SecurityEvent": [
            {"TimeGenerated": ts, "Computer": "ca01.copperfinch.local", "EventID": 4886, "Requester": "COPPERFINCH\\svc_web", "RequestId": "101", "Subject": "CN=Administrator,CN=Users,DC=copperfinch,DC=local", "Attributes": "san:upn=administrator@copperfinch.local", "Disposition": "Pending"},
            {"TimeGenerated": "2026-12-06T19:15:02Z", "Computer": "ca01.copperfinch.local", "EventID": 4887, "Requester": "COPPERFINCH\\svc_web", "RequestId": "101", "Subject": "CN=Administrator,CN=Users,DC=copperfinch,DC=local", "Attributes": "san:upn=administrator@copperfinch.local", "Disposition": "Issued"},
        ],
        "NTANetAnalytics": [
            {"TimeGenerated": ts, "SrcIp": "10.10.2.15", "DestIp": "10.10.1.10", "DestPort": 88, "SrcSubnet": "snet-k8s", "DestSubnet": "snet-ad", "SrcVm": "k8s01", "DestVm": "dc01", "FlowStatus": "Allowed", "FlowType": "IntraVNet", "FlowStartTime": ts, "AllowedOutFlows": 4, "DeniedOutFlows": 0, "BytesSrcToDest": 2048, "L4Protocol": "T"},
            {"TimeGenerated": ts, "SrcIp": "10.10.2.15", "DestIp": "10.10.1.11", "DestPort": 445, "SrcSubnet": "snet-k8s", "DestSubnet": "snet-ad", "SrcVm": "k8s01", "DestVm": "ca01", "FlowStatus": "Allowed", "FlowType": "IntraVNet", "FlowStartTime": ts, "AllowedOutFlows": 6, "DeniedOutFlows": 0, "BytesSrcToDest": 4096, "L4Protocol": "T"},
            {"TimeGenerated": ts, "SrcIp": "10.10.2.15", "DestIp": "10.10.1.12", "DestPort": 3389, "SrcSubnet": "snet-k8s", "DestSubnet": "snet-ad", "SrcVm": "k8s01", "DestVm": "fs01", "FlowStatus": "Allowed", "FlowType": "IntraVNet", "FlowStartTime": ts, "AllowedOutFlows": 2, "DeniedOutFlows": 0, "BytesSrcToDest": 1024, "L4Protocol": "T"},
        ],
        "DNSQueryLogs": [
            {"TimeGenerated": ts, "QueryName": "api.anthropic.com", "QueryType": "A", "SourceIpAddress": "10.10.2.20", "ResponseCode": 0, "VirtualNetworkId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet1"},
            {"TimeGenerated": ts, "QueryName": "demo.oastify.com", "QueryType": "A", "SourceIpAddress": "10.10.2.20", "ResponseCode": 0, "VirtualNetworkId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet1"},
        ],
        "AZKVAuditLogs": [
            {"TimeGenerated": ts, "OperationName": "SecretGet", "CallerIpAddress": "203.0.113.10", "Identity": {"claim": {"appid": "11111111-2222-3333-4444-555555555555"}}, "RequestUri": "https://kv-copperfinch.vault.azure.net/secrets/canary-vault-secret-test", "HttpStatusCode": 200, "ResultSignature": "OK", "_ResourceId": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-copperfinch"},
        ],
        "AADRiskyUsers": [
            {"TimeGenerated": ts, "Id": "aaaa1111-2222-3333-4444-555555555555", "UserPrincipalName": "admin.test@copperfinch.example", "UserDisplayName": "Admin Test", "RiskLevel": "high", "RiskState": "atRisk", "RiskDetail": "none", "RiskLastUpdatedDateTime": ts},
        ],
        "AADUserRiskEvents": [
            {"TimeGenerated": ts, "Id": "bbbb1111-2222-3333-4444-555555555555", "UserPrincipalName": "admin.test@copperfinch.example", "UserDisplayName": "Admin Test", "UserId": "aaaa1111-2222-3333-4444-555555555555", "RiskLevel": "high", "RiskState": "atRisk", "RiskDetail": "none", "RiskEventType": "unfamiliarFeatures", "IpAddress": "203.0.113.10", "DetectionTimingType": "realtime", "AdditionalInfo": {}, "DetectedDateTime": ts, "ActivityDateTime": ts},
        ],
        "AWSCloudTrail": [
            {"TimeGenerated": ts, "EventName": "CreateAccessKey", "ErrorCode": "", "UserIdentityType": "AssumedRole", "UserIdentityArn": "arn:aws:sts::123456789012:assumed-role/WebRole/i-0abcdef1234567890", "RecipientAccountId": "123456789012", "SourceIpAddress": "198.51.100.25", "RequestParameters": "{\"userName\":\"svc-backup\"}", "UserAgent": "Boto3/1.43.0 lang/python#3.12", "ManagementEvent": True, "EventSource": "iam.amazonaws.com"},
        ],
        "DeviceProcessEvents": [
            {"TimeGenerated": ts, "DeviceId": "dev-01", "DeviceName": "ws01.copperfinch.local", "AccountName": "operator", "AccountDomain": "COPPERFINCH", "FileName": "subfinder", "FolderPath": "/usr/local/bin/subfinder", "ProcessCommandLine": "subfinder -d copperfinch.example", "ProcessId": 4200, "InitiatingProcessId": 4100, "InitiatingProcessParentId": 4000, "InitiatingProcessFileName": "aider", "InitiatingProcessParentFileName": "bash", "InitiatingProcessCommandLine": "aider --yes"},
        ],
    }

    counts: dict[str, int] = {}
    staging_dir.mkdir(parents=True, exist_ok=True)
    for tbl, rows in fixtures.items():
        tmp = staging_dir / f"_seed_{tbl}.jsonl"
        tmp.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        counts[tbl] = ingest_jsonl_file(client, tmp, tbl, schemas.get(tbl, {}), staging_dir, clear_first=True)
        tmp.unlink(missing_ok=True)
    return counts


def extract_workbook_params(repo: pathlib.Path) -> dict[str, str]:
    wb = json.loads((repo / "AgentDrivenIntrusionHunting.workbook.json").read_text(encoding="utf-8"))
    params: dict[str, str] = {}

    def walk(obj: Any):
        if isinstance(obj, dict):
            if obj.get("type") == 9 and "parameters" in obj.get("content", {}):
                for p in obj["content"]["parameters"]:
                    nm = p.get("name")
                    val = p.get("value")
                    if nm and nm not in params:
                        params[nm] = "" if val is None else str(val)
            for v in obj.values():
                walk(v)
        elif isinstance(obj, list):
            for x in obj:
                walk(x)

    walk(wb)
    return params


def escape_kql_json_string(val: str) -> str:
    return json.dumps(val)[1:-1]


def substitute_tokens(kql: str, params: dict[str, str], start_iso: str, end_iso: str) -> str:
    out = (
        kql.replace("{TimeRange:start}", f"datetime({start_iso})")
        .replace("{TimeRange:end}", f"datetime({end_iso})")
        .replace("{TimeRange:grain}", "1h")
    )

    def repl(m: re.Match[str]) -> str:
        name = m.group(1)
        fmt = m.group(2)
        if name not in params:
            return m.group(0)
        val = params[name]
        if fmt == "escapejson":
            return escape_kql_json_string(val)
        return val

    return re.sub(r"\{([A-Za-z][A-Za-z0-9_]*)(?::([A-Za-z0-9_]+))?\}", repl, out)


def run_workbook_queries(
    client: KustoClient,
    repo: pathlib.Path,
    start_iso: str,
    end_iso: str,
    overrides: dict[str, str] | None = None,
    only_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    params = extract_workbook_params(repo)
    params.setdefault("IocMode", "highlight")
    params.setdefault("ContainmentTime", "")
    params.setdefault("ConnectorTable", "CustomConnector_CL")
    params.setdefault("ChartGrain", "1h")
    params.setdefault("Sel", "none")
    params.setdefault("BaselineDays", "30")
    if overrides:
        params.update(overrides)

    # Compute real IocJson and FilterJson inside Kusto emulator
    for pname, fname in [
        ("IocJson", "queries/99-shared-and-parameters/PARAM-IocJson_suspect-ioc-and-watchlist-parser.kql"),
        ("FilterJson", "queries/99-shared-and-parameters/PARAM-FilterJson_allowlist-parser.kql"),
    ]:
        pq = substitute_tokens((repo / fname).read_text(encoding="utf-8"), params, start_iso, end_iso)
        _, rows = client.query(pq)
        params[pname] = str(rows[0][0]) if rows and rows[0] else "{}"

    results: list[dict[str, Any]] = []
    kql_files = sorted((repo / "queries").rglob("*.kql"))
    for f in kql_files:
        if f.name.endswith(".arg.kql") or f.name.endswith(".arm.kql"):
            continue
        qid = f.stem.split("_")[0]
        if qid.startswith("PARAM-"):
            continue
        if only_ids and qid not in only_ids:
            continue
        raw_kql = f.read_text(encoding="utf-8")
        rendered = substitute_tokens(raw_kql, params, start_iso, end_iso)
        t0 = time.time()
        try:
            cols, rows = client.query(rendered, timeout=60)
            sev_counts: dict[str, int] = {}
            if "Severity" in cols:
                sidx = cols.index("Severity")
                for r in rows:
                    sv = str(r[sidx])
                    sev_counts[sv] = sev_counts.get(sv, 0) + 1
            results.append({
                "id": qid,
                "file": str(f.relative_to(repo)),
                "status": "ok",
                "rows": len(rows),
                "severities": sev_counts,
                "duration_ms": int((time.time() - t0) * 1000),
                "sample": dict(zip(cols, rows[0])) if rows else None,
            })
        except Exception as exc:
            results.append({
                "id": qid,
                "file": str(f.relative_to(repo)),
                "status": "error",
                "rows": 0,
                "error": str(exc),
                "duration_ms": int((time.time() - t0) * 1000),
            })
    return results


def write_reports(results: list[dict[str, Any]], out_dir: pathlib.Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "replay-report.json").write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    ok = [r for r in results if r["status"] == "ok"]
    errs = [r for r in results if r["status"] == "error"]
    hits = [r for r in ok if r["rows"] > 0]
    lines = [
        "# Kusto Emulator Replay Report",
        "",
        f"- Queries executed: {len(results)}",
        f"- Passed (compiled and ran): {len(ok)}",
        f"- Failed: {len(errs)}",
        f"- Queries with hits: {len(hits)}",
        "",
        "## Firing Queries",
        "",
        "| ID | Rows | Severities | File |",
        "|---|---|---|---|",
    ]
    for r in hits:
        sevs = ", ".join(f"{k}={v}" for k, v in r["severities"].items()) or "-"
        lines.append(f"| {r['id']} | {r['rows']} | {sevs} | {r['file']} |")
    if errs:
        lines += ["", "## Failed Queries", "", "| ID | Error |", "|---|---|"]
        for r in errs:
            msg = r["error"].replace("\n", " ")[:220]
            lines.append(f"| {r['id']} | {msg} |")
    (out_dir / "replay-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Replay Sentinel dataset and run workbook KQL in local Kusto Emulator.")
    ap.add_argument("--repo", type=pathlib.Path, required=True, help="Path to agent-driven-intrusion-hunting repo")
    ap.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--staging", type=pathlib.Path, default=DEFAULT_STAGING)
    ap.add_argument("--data-dir", type=pathlib.Path, default=None, help="Path to AIR-DS-2026-001/Azure Logs directory")
    ap.add_argument("--smoke", action="store_true", help="Seed synthetic test rows and verify workbook detections")
    ap.add_argument("--run-workbook", action="store_true", help="Run all Logs .kql queries in the workbook")
    ap.add_argument("--start", default="2026-12-06T18:30:00Z")
    ap.add_argument("--end", default="2026-12-07T00:30:00Z")
    ap.add_argument("--decoy-names", default="", help="Optional DecoyNames parameter value")
    ap.add_argument("--only", nargs="*", default=None, help="Optional list of query IDs to run")
    ap.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path.home() / ".kusto-replay-data" / "reports")
    args = ap.parse_args()

    client = KustoClient(args.endpoint, args.db)
    schemas = parse_coverage_matrix(args.repo)
    print(f"Creating/merging {len(schemas)} Sentinel stub tables in {args.db}...")
    create_all_stub_tables(client, schemas)

    if args.data_dir:
        print(f"Ingesting JSONL(.gz) tables from {args.data_dir}...")
        load_dataset_dir(client, args.data_dir, schemas, args.staging)

    if args.smoke:
        print("Seeding synthetic smoke dataset...")
        seed_smoke_data(client, schemas, args.staging)

    if args.run_workbook or args.smoke:
        overrides = {}
        if args.decoy_names:
            overrides["DecoyNames"] = args.decoy_names
        elif args.smoke:
            overrides["DecoyNames"] = "canary-vault-secret-test"
        results = run_workbook_queries(
            client,
            args.repo,
            args.start,
            args.end,
            overrides=overrides,
            only_ids=set(args.only) if args.only else None,
        )
        write_reports(results, args.out_dir)
        ok = sum(1 for r in results if r["status"] == "ok")
        errs = [r for r in results if r["status"] == "error"]
        hits = [r for r in results if r["status"] == "ok" and r["rows"] > 0]
        print(f"EXECUTED: total={len(results)} ok={ok} errors={len(errs)} hits={len(hits)}")
        for r in hits:
            print(f"  HIT {r['id']:8s} rows={r['rows']:3d} sev={r['severities']}")
        for r in errs:
            print(f"  ERR {r['id']:8s} {r['error'][:200]}")
        return 1 if errs else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
