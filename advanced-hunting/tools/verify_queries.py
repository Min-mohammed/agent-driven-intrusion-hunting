#!/usr/bin/env python3
"""Static schema and KQL verifier for Microsoft Defender XDR Advanced Hunting queries.

Validates every .kql file under advanced-hunting/ against tools/defender-xdr-schema.json
(sourced from learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables).
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "tools" / "defender-xdr-schema.json"

SENTINEL_ONLY_TABLES = {
    "SecurityEvent",
    "SigninLogs",
    "AuditLogs",
    "AzureActivity",
    "AzureDiagnostics",
    "OfficeActivity",
    "CommonSecurityLog",
    "SecurityAlert",
    "W3CIISLog",
    "Syslog",
    "DnsEvents",
    "ASimDnsActivityLogs",
    "AZFWApplicationRule",
    "AZKVAuditLogs",
    "AGWAccessLogs",
    "AppServiceHTTPLogs",
    "AppServiceConsoleLogs",
    "AppServiceAuditLogs",
    "StorageBlobLogs",
    "StorageFileLogs",
    "AWSCloudTrail",
    "GCPAuditLogs",
    "MicrosoftGraphActivityLogs",
    "AADServicePrincipalSignInLogs",
    "AADManagedIdentitySignInLogs",
    "AADNonInteractiveUserSignInLogs",
    "ADFSSignInLogs",
    "AKSAudit",
    "AKSAuditAdmin",
    "CopilotActivity",
    "AzureDevOpsAuditing",
}

MDE_TABLES = {
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceRegistryEvents",
    "DeviceEvents",
    "DeviceLogonEvents",
    "DeviceInfo",
}

KQL_KEYWORDS = {
    "let", "where", "extend", "project", "project-away", "project-keep", "project-rename",
    "project-reorder", "summarize", "by", "sort", "order", "asc", "desc", "nulls", "first",
    "last", "take", "limit", "top", "distinct", "join", "kind", "inner", "leftouter",
    "rightouter", "fullouter", "leftanti", "rightanti", "leftsemi", "rightsemi", "innerunique",
    "on", "union", "isfuzzy", "withsource", "true", "false", "and", "or", "not", "in", "in~",
    "has", "has_any", "has_all", "hasprefix", "hassuffix", "startswith", "endswith", "matches",
    "regex", "between", "ago", "now", "bin", "bin_at", "case", "iff", "iif", "coalesce",
    "tostring", "tolong", "toint", "toreal", "todouble", "tobool", "todatetime", "totimespan",
    "tolower", "toupper", "isempty", "isnotempty", "isnull", "isnotnull", "isnull", "strlen",
    "substring", "indexof", "split", "strcat", "strcat_array", "replace_string", "replace_regex",
    "trim", "trim_start", "trim_end", "extract", "extract_all", "parse_json", "parse_url",
    "parse_path", "todynamic", "dynamic", "pack", "pack_array", "bag_pack", "bag_keys",
    "array_length", "set_difference", "set_intersect", "set_union", "set_has_element",
    "mv-expand", "mv-apply", "make-series", "make_set", "make_set_if", "make_list",
    "make_list_if", "count", "countif", "dcount", "dcountif", "sum", "sumif", "avg", "avgif",
    "min", "minif", "max", "maxif", "arg_max", "arg_min", "any", "take_any", "percentile",
    "stdev", "stdevif", "prev", "next", "row_number", "serialize", "materialize", "datatable",
    "print", "range", "datetime", "timespan", "string", "long", "int", "real", "bool",
    "boolean", "guid", "ipv4_is_private", "ipv4_is_in_range", "ipv4_is_in_any_range",
    "ipv4_is_match", "parse_ipv4", "format_datetime", "datetime_diff", "ingestion_time",
    "column_ifexists", "url_decode", "base64_decode_tostring", "hash_sha256", "round",
    "abs", "floor", "ceiling", "log10", "iff", "of", "step", "from", "to", "default",
    "bag_unpack", "evaluate", "as", "hint", "shufflekey", "strategy", "broadcast",
    "array_index_of", "array_slice", "array_concat", "count_distinct", "count_distinctif",
    "toscalar", "typeof", "gettype", "regex", "cs", "like", "not", "null", "int64", "uint64",
}

FORBIDDEN_CHARS = {
    "\u2014": "em dash",
    "\u2013": "en dash",
    "\u2018": "left curly single quote",
    "\u2019": "right curly single quote",
    "\u201c": "left curly double quote",
    "\u201d": "right curly double quote",
    "\u2192": "unicode arrow",
}


def strip_strings_and_comments(text: str) -> str:
    """Replace string literals and // comments with spaces while keeping line breaks."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "@" and i + 1 < n and text[i + 1] in ('"', "'"):
            quote = text[i + 1]
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == quote:
                    if i + 1 < n and text[i + 1] == quote:
                        out.append("  ")
                        i += 2
                        continue
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if text[i] == quote:
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_balanced_brackets(code: str) -> list[str]:
    stack: list[tuple[str, int]] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    errors: list[str] = []
    line = 1
    for ch in code:
        if ch == "\n":
            line += 1
        elif ch in "([{":
            stack.append((ch, line))
        elif ch in ")]}":
            if not stack or stack[-1][0] != pairs[ch]:
                errors.append(f"unmatched '{ch}' on line {line}")
            else:
                stack.pop()
    for ch, ln in stack:
        errors.append(f"unclosed '{ch}' opened on line {ln}")
    return errors


def parse_header(text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if not line.startswith("//"):
            break
        m = re.match(r"^//\s*([A-Z0-9 &/-]+):\s*(.*)$", line)
        if m:
            headers[m.group(1).strip()] = m.group(2).strip()
    return headers


def extract_table_blocks(code: str, valid_tables: set[str]) -> list[tuple[str, str]]:
    """Find each base table reference and capture its immediate pipe clauses before a join/union/semicolon."""
    blocks: list[tuple[str, str]] = []
    pattern = re.compile(
        r"(?:^|[;\n\(,])\s*(" + "|".join(sorted(valid_tables, key=len, reverse=True)) + r")\b",
        re.M,
    )
    for m in pattern.finditer(code):
        tbl = m.group(1)
        start = m.end()
        # Capture until semicolon, closing paren at depth 0, or join/union boundary
        depth = 0
        pos = start
        n = len(code)
        while pos < n:
            ch = code[pos]
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            elif ch == ";" and depth == 0:
                break
            pos += 1
        blocks.append((tbl, code[start:pos]))
    return blocks


def extract_assigned_names(segment: str) -> set[str]:
    names: set[str] = set()
    # Assignment patterns: extend Name = expr, project Name = expr, summarize Name = expr, , Name = expr, (A, B) = arg_max(...)
    for m in re.finditer(
        r"(?:^|[,|\(]|\b(?:extend|project|project-rename|summarize|by)\s+)\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)",
        segment,
        re.M,
    ):
        names.add(m.group(1))
    for m in re.finditer(r"\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*=", segment):
        names.add(m.group(1))
        names.add(m.group(2))
    # datatable(Col:type, ...)
    for m in re.finditer(r"datatable\s*\(([^)]*)\)", segment, re.S):
        for cm in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*:", m.group(1)):
            names.add(cm.group(1))
    # mv-expand X to typeof(...)
    for m in re.finditer(r"mv-expand\s+([A-Za-z_][A-Za-z0-9_]*)", segment):
        names.add(m.group(1))
    return names


def check_table_columns(
    tbl: str,
    block: str,
    table_cols: set[str],
    let_names: set[str],
    all_tables: set[str],
) -> list[str]:
    """Validate direct column references in the initial pipe stages on a single base table."""
    errors: list[str] = []
    # Split pipeline stages at top-level '|'
    stages: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in block:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        if ch == "|" and depth == 0:
            stages.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    stages.append("".join(buf))

    derived: set[str] = set()
    for st in stages:
        s = st.strip()
        if not s:
            continue
        op_match = re.match(r"^([A-Za-z_-]+)\b", s)
        if not op_match:
            continue
        op = op_match.group(1).lower()
        # Once a join or union or summarize changes the row schema, track carefully:
        if op in ("join", "union"):
            # Stop strict base-table column checking past cross-table join/union
            break
        # Check identifiers in where / extend / project / summarize / distinct / sort
        if op in ("where", "extend", "project", "summarize", "distinct", "sort", "order", "top"):
            # Record newly assigned names on the LHS of '=' before checking RHS, or after
            lhs_names = set()
            if op in ("extend", "project", "summarize"):
                lhs_names = extract_assigned_names(s)
            # Remove bracketed display column names like ["First Seen"]
            cleaned = re.sub(r"\[[^\]]*\]", " ", s)
            # Remove dot-accessed JSON subfields like AdditionalFields.TargetAccount
            cleaned = re.sub(r"\.[A-Za-z_][A-Za-z0-9_]*", " ", cleaned)
            # Remove function call names: ident(
            cleaned = re.sub(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", " (", cleaned)
            # Remove assignment LHS names
            if op in ("extend", "project", "summarize"):
                cleaned = re.sub(r"(?:^|[,(])\s*[A-Za-z_][A-Za-z0-9_]*\s*=(?!=)", " ", cleaned)
                cleaned = re.sub(r"\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*[A-Za-z_][A-Za-z0-9_]*\s*\)\s*=", " ", cleaned)
            # Remove named parameters like kind=inner or withsource=Table
            cleaned = re.sub(r"\b[A-Za-z_][A-Za-z0-9_]*\s*=\s*[A-Za-z_][A-Za-z0-9_]*", " ", cleaned)
            # Remove timespan/number literals like 15m, 1d, 24h, 30d, 10s
            cleaned = re.sub(r"\b\d+[smhd]\b", " ", cleaned)

            for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cleaned):
                low = tok.lower()
                if (
                    low in KQL_KEYWORDS
                    or tok in table_cols
                    or tok in derived
                    or tok in let_names
                    or tok in all_tables
                    or tok in lhs_names
                    or tok.startswith("_")
                ):
                    continue
                # Common KQL summarize auto-generated names like count_
                if tok.endswith("_") and tok[:-1].lower() in ("count", "sum", "avg", "min", "max", "dcount"):
                    continue
                errors.append(f"unknown column '{tok}' on table '{tbl}' in '{op}' stage")

            if op == "summarize":
                # After summarize, schema becomes only group-by + aggregated columns
                by_cols = set()
                by_m = re.search(r"\bby\b(.*)$", s, re.S)
                if by_m:
                    by_part = by_m.group(1)
                    by_cols |= extract_assigned_names(by_part)
                    for idm in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", by_part):
                        if idm in table_cols or idm in derived:
                            by_cols.add(idm)
                derived = lhs_names | by_cols | {"count_"}
                table_cols = set()  # base columns are no longer directly in scope after summarize
            elif op == "project":
                kept = set()
                for idm in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", s):
                    if idm in table_cols or idm in derived:
                        kept.add(idm)
                derived = lhs_names | kept
                table_cols = set()
            else:
                derived |= lhs_names
        elif op == "project-rename":
            derived |= extract_assigned_names(s)
        elif op == "mv-expand":
            derived |= extract_assigned_names(s)
    return errors


def check_custom_detection(text: str, code: str, tables_found: list[str], schema: dict) -> list[str]:
    errors: list[str] = []
    if len(tables_found) != 1:
        errors.append(f"custom detection must reference exactly 1 table, found {tables_found}")
    if re.search(r"\|\s*where\s+Timestamp\b", code):
        errors.append("custom detection must not hardcode a Timestamp filter (Defender prefilters by lookback)")
    if re.search(r"\|\s*(take|limit)\s+\d+\s*$", code.strip()):
        errors.append("custom detection must not end with take/limit")

    # Check final projection contains Timestamp, ReportId, and required entity column
    lines = [ln.strip() for ln in code.splitlines() if ln.strip()]
    tail = "\n".join(lines[-8:])
    has_project = bool(re.search(r"\|\s*project\b", tail))
    has_summarize = bool(re.search(r"\|\s*summarize\b", code))
    if has_project or has_summarize:
        if not re.search(r"\bTimestamp\b", tail):
            errors.append("custom detection final output must project Timestamp")
        if not re.search(r"\bReportId\b", tail):
            errors.append("custom detection final output must project ReportId")
        if tables_found:
            tbl = tables_found[0]
            if tbl in MDE_TABLES:
                if not re.search(r"\bDeviceId\b", tail):
                    errors.append(f"MDE custom detection on {tbl} must project DeviceId")
            else:
                entity_cols = (
                    "AccountObjectId",
                    "AccountUpn",
                    "AccountSid",
                    "DeviceId",
                    "ServicePrincipalId",
                    "ApplicationId",
                )
                if not any(re.search(rf"\b{c}\b", tail) for c in entity_cols):
                    errors.append(f"custom detection on {tbl} must project an entity identifier column")
    return errors


def verify_file(path: pathlib.Path, schema: dict) -> list[str]:
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(ROOT).as_posix()
    is_cd = rel.startswith("custom-detections/")
    errors: list[str] = []

    # Character hygiene
    for bad_ch, desc in FORBIDDEN_CHARS.items():
        if bad_ch in text:
            errors.append(f"contains forbidden character: {desc}")

    # Header checks
    headers = parse_header(text)
    if is_cd:
        required_headers = ["DETECTION", "MITRE ATT&CK", "PURPOSE", "FREQUENCY", "SEVERITY", "IMPACTED ASSETS", "TABLES"]
    else:
        required_headers = ["HUNT", "MITRE ATT&CK", "PURPOSE", "TYPE", "TABLES"]
    for h in required_headers:
        if h not in headers or not headers[h]:
            errors.append(f"missing required header '// {h}:'")

    # Template parameter leak checks (Sentinel workbook placeholders or unexpanded generator tokens)
    if re.search(r"\{[A-Z][A-Za-z0-9_]*(?::[A-Za-z0-9_]+)?\}", text):
        errors.append("contains unresolved Sentinel workbook parameter placeholder '{...}'")
    if re.search(r"@@[A-Z]+:[A-Za-z0-9_]+@@", text):
        errors.append("contains unresolved generator placeholder '@@...@@'")

    code = strip_strings_and_comments(text)

    # Balanced brackets
    errors.extend(check_balanced_brackets(code))

    # Disallowed operators / Sentinel column names
    if re.search(r"\bcontains\b|\bcontains_cs\b|!contains\b", code):
        errors.append("uses 'contains' operator (use has/has_any/=~ instead)")
    if re.search(r"\bproject\s*\*", code):
        errors.append("uses 'project *'")
    if re.search(r"\bTimeGenerated\b", code):
        errors.append("references 'TimeGenerated' (Defender Advanced Hunting uses 'Timestamp')")

    # Deprecated & Sentinel-only tables
    for old_tbl, new_tbl in schema["deprecatedTables"].items():
        if re.search(rf"\b{old_tbl}\b", code):
            errors.append(f"uses deprecated table '{old_tbl}' (replaced by '{new_tbl}')")
    for s_tbl in SENTINEL_ONLY_TABLES:
        if re.search(rf"\b{s_tbl}\b", code):
            errors.append(f"uses Sentinel-only table '{s_tbl}'")

    # Deprecated columns
    for tbl_name, col_map in schema["deprecatedColumns"].items():
        if re.search(rf"\b{tbl_name}\b", code):
            for old_col, new_col in col_map.items():
                if re.search(rf"\b{old_col}\b", code):
                    errors.append(f"uses deprecated column '{old_col}' on '{tbl_name}' (replaced by '{new_col}')")

    # Collect let variable names
    let_names = set(re.findall(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", code))

    # Identify referenced schema tables
    valid_tables = set(schema["tables"].keys())
    referenced_tables = sorted(
        {t for t in valid_tables if re.search(rf"\b{t}\b", code)}
    )
    if not referenced_tables:
        errors.append("references no recognized Defender XDR Advanced Hunting table")

    # Compare // TABLES: header with actual referenced tables
    if "TABLES" in headers:
        declared = sorted({t.strip() for t in headers["TABLES"].split(",") if t.strip()})
        if declared != referenced_tables:
            errors.append(f"// TABLES header {declared} does not match referenced tables {referenced_tables}")

    # Validate direct column references on every base table block
    for tbl, block in extract_table_blocks(code, valid_tables):
        tbl_cols = set(schema["tables"][tbl]["columns"].keys())
        errors.extend(check_table_columns(tbl, block, tbl_cols, let_names, valid_tables))

    # Interactive vs Custom Detection specifics
    if is_cd:
        errors.extend(check_custom_detection(text, code, referenced_tables, schema))
    else:
        if not re.search(r"\bTimestamp\b", code):
            errors.append("interactive hunting query does not reference 'Timestamp'")
        if not re.search(r"\|\s*(take|limit)\s+\d+\s*$", code.strip()):
            errors.append("interactive hunting query must end with 'take <N>' or 'limit <N>'")

    return errors


def main() -> int:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    kql_files = sorted(ROOT.rglob("*.kql"))
    if not kql_files:
        print("No .kql files found under advanced-hunting/.")
        return 1

    total_errors = 0
    for f in kql_files:
        errs = verify_file(f, schema)
        rel = f.relative_to(ROOT).as_posix()
        if errs:
            print(f"FAIL {rel}")
            for e in errs:
                print(f"  - {e}")
            total_errors += len(errs)
        else:
            print(f"PASS {rel}")

    print(
        f"\nVerified {len(kql_files)} queries against {len(schema['tables'])} live Defender XDR tables "
        f"(docs updated {schema['docsUpdatedAt']}): {total_errors} error(s)."
    )
    return 1 if total_errors else 0


if __name__ == "__main__":
    sys.exit(main())
