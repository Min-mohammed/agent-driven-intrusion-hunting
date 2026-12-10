#!/usr/bin/env python3
"""Static schema and KQL verifier for Microsoft Defender XDR Advanced Hunting queries.

Validates every .kql file under advanced-hunting/ against tools/defender-xdr-schema.json
(sourced from learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "tools" / "defender-xdr-schema.json"
INDICATOR_PATH = ROOT / "tools" / "reported-indicators.json"
INDICATOR_TYPES = {"ReportedInfraIPs": "ipv4", "ReportedInfraDomains": "domain", "ReportedFileHashes": "sha256"}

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

AGG_FUNCTIONS = {
    "count", "countif", "dcount", "dcountif", "count_distinct", "count_distinctif",
    "sum", "sumif", "avg", "avgif", "min", "minif", "max", "maxif", "arg_max", "arg_min",
    "any", "anyif", "take_any", "take_anyif", "make_set", "make_set_if", "make_list",
    "make_list_if", "make_bag", "make_bag_if", "percentile", "percentiles", "stdev",
    "stdevif", "stdevp", "variance", "varianceif", "binary_all_and", "binary_all_or",
    "binary_all_xor", "hll", "hll_merge", "tdigest", "tdigest_merge", "buildschema",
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
    "tolower", "toupper", "isempty", "isnotempty", "isnull", "isnotnull", "strlen",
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
    "abs", "floor", "ceiling", "log10", "of", "step", "from", "to", "default",
    "bag_unpack", "evaluate", "as", "hint", "shufflekey", "strategy", "broadcast",
    "array_index_of", "array_slice", "array_concat", "count_distinct", "count_distinctif",
    "toscalar", "typeof", "gettype", "cs", "like", "null", "int64", "uint64",
    "min_of", "max_of", "format_timespan", "startofday", "startofhour", "startofweek",
    "dayofweek", "hourofday", "reverse", "countof", "parse_csv", "parse_ipv4_mask",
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


def split_top_level(expr: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in expr:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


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


def check_re2_regexes(text: str) -> list[str]:
    """Detect PCRE lookaround assertions unsupported by KQL's RE2 engine."""
    errors: list[str] = []
    lines_no_comments = "\n".join(
        re.sub(r"//.*$", "", ln) for ln in text.splitlines()
    )
    # Only flag lookaround syntax inside files that invoke KQL regex operators
    if not re.search(r"\b(matches\s+regex|replace_regex|extract|extract_all)\b", lines_no_comments):
        return errors
    pcre_only = re.compile(r"\(\?[=!<]")
    for m in re.finditer(r'@?"((?:""|\\.|[^"\\])*)"|@?\'((?:\'\'|\\.|[^\'\\])*)\'', lines_no_comments):
        lit = m.group(1) if m.group(1) is not None else m.group(2)
        if lit and pcre_only.search(lit):
            errors.append(f"RE2-incompatible lookaround in string/regex: {lit[:80]}")
    return errors


def check_duplicate_stage_declarations(code: str) -> list[str]:
    """Catch KS171 duplicate declarations in any extend/project stage, including after joins/unions."""
    errors: list[str] = []
    for m in re.finditer(r"\|\s*(extend|project)\b([^|;]*)", code):
        op = m.group(1)
        body = m.group(2).strip()
        seen: set[str] = set()
        for item in split_top_level(body, ","):
            decls, _ = parse_item_target_and_rhs(item)
            for d in decls:
                if d in seen:
                    errors.append(f"duplicate column declaration '{d}' in '{op}' stage (KS171)")
                seen.add(d)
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
    """Find each base table reference (including after '=' or 'union') and capture its pipe clauses."""
    blocks: list[tuple[str, str]] = []
    tbl_alt = "|".join(sorted(valid_tables, key=len, reverse=True))
    pattern = re.compile(
        r"(?:^|[;\n\(,=]|\bunion\b(?:\s+isfuzzy\s*=\s*(?:true|false))?)\s*(" + tbl_alt + r")\b",
        re.M,
    )
    for m in pattern.finditer(code):
        tbl = m.group(1)
        start = m.end()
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


def parse_item_target_and_rhs(item: str) -> tuple[list[str], str]:
    """Return (declared_names, rhs_expr) for a top-level comma item in extend/project/summarize."""
    tm = re.match(r"^\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*=(?!=)(.*)$", item, re.S)
    if tm:
        return [tm.group(1), tm.group(2)], tm.group(3).strip()
    bm = re.match(r"^\[[^\]]*\]\s*=(?!=)(.*)$", item, re.S)
    if bm:
        return [], bm.group(1).strip()
    am = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)(.*)$", item, re.S)
    if am:
        return [am.group(1)], am.group(2).strip()
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", item):
        return [item], item
    return [], item


def extract_arg_max_cols(expr: str) -> set[str]:
    cols: set[str] = set()
    m = re.match(r"^(?:arg_max|arg_min)\s*\((.*)\)$", expr.strip(), re.S)
    if not m:
        return cols
    args = split_top_level(m.group(1), ",")
    for a in args:
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", a):
            cols.add(a)
    return cols


def extract_expr_identifiers(expr: str) -> list[str]:
    cleaned = re.sub(r"\[[^\]]*\]", " ", expr)
    cleaned = re.sub(r"\.[A-Za-z_][A-Za-z0-9_]*", " ", cleaned)
    cleaned = re.sub(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", " (", cleaned)
    cleaned = re.sub(r"\b(?:kind|isfuzzy|withsource|hint\.[a-z_]+)\s*=\s*[A-Za-z_][A-Za-z0-9_]*", " ", cleaned)
    cleaned = re.sub(r"\b\d+[smhd]\b", " ", cleaned)
    cleaned = re.sub(r"\b0x[0-9A-Fa-f]+\b", " ", cleaned)
    return re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cleaned)


def check_table_columns(
    tbl: str,
    block: str,
    table_cols: set[str],
    deprecated_cols: dict[str, str],
    let_names: set[str],
    all_tables: set[str],
) -> list[str]:
    """Validate column references, duplicate declarations, and summarize aggregations on a base table."""
    errors: list[str] = []
    stages = split_top_level(block, "|")
    in_scope = set(table_cols)

    for st in stages:
        s = st.strip()
        if not s:
            continue
        op_match = re.match(r"^([A-Za-z_-]+)\b(.*)$", s, re.S)
        if not op_match:
            continue
        op = op_match.group(1).lower()
        body = op_match.group(2).strip()

        if op in ("join", "union"):
            break

        if op in ("where", "distinct", "sort", "order", "top"):
            for tok in extract_expr_identifiers(body):
                if tok in deprecated_cols and tok not in in_scope:
                    errors.append(f"deprecated column '{tok}' on '{tbl}' (use '{deprecated_cols[tok]}')")
                    continue
                if (
                    tok.lower() in KQL_KEYWORDS
                    or tok in in_scope
                    or tok in let_names
                    or tok in all_tables
                    or tok.startswith("_")
                ):
                    continue
                errors.append(f"unknown column '{tok}' on table '{tbl}' in '{op}' stage")

        elif op == "extend":
            seen_declared: set[str] = set()
            stage_new: set[str] = set()
            for item in split_top_level(body, ","):
                decls, rhs = parse_item_target_and_rhs(item)
                for d in decls:
                    if d in seen_declared:
                        errors.append(f"duplicate column declaration '{d}' in 'extend' on table '{tbl}' (KS171)")
                    seen_declared.add(d)
                for tok in extract_expr_identifiers(rhs):
                    if tok in deprecated_cols and tok not in in_scope:
                        errors.append(f"deprecated column '{tok}' on '{tbl}' (use '{deprecated_cols[tok]}')")
                        continue
                    if (
                        tok.lower() in KQL_KEYWORDS
                        or tok in in_scope
                        or tok in stage_new
                        or tok in let_names
                        or tok in all_tables
                        or tok.startswith("_")
                    ):
                        continue
                    errors.append(f"unknown column '{tok}' on table '{tbl}' in 'extend' stage")
                stage_new.update(decls)
            in_scope |= stage_new

        elif op == "project":
            seen_declared = set()
            next_scope: set[str] = set()
            for item in split_top_level(body, ","):
                decls, rhs = parse_item_target_and_rhs(item)
                for d in decls:
                    if d in seen_declared:
                        errors.append(f"duplicate column declaration '{d}' in 'project' on table '{tbl}' (KS171)")
                    seen_declared.add(d)
                for tok in extract_expr_identifiers(rhs):
                    if tok in deprecated_cols and tok not in in_scope:
                        errors.append(f"deprecated column '{tok}' on '{tbl}' (use '{deprecated_cols[tok]}')")
                        continue
                    if (
                        tok.lower() in KQL_KEYWORDS
                        or tok in in_scope
                        or tok in let_names
                        or tok in all_tables
                        or tok.startswith("_")
                    ):
                        continue
                    errors.append(f"unknown column '{tok}' on table '{tbl}' in 'project' stage")
                next_scope.update(decls)
            in_scope = next_scope

        elif op == "summarize":
            by_idx = -1
            depth = 0
            i = 0
            while i < len(body):
                ch = body[i]
                if ch in "([":
                    depth += 1
                elif ch in ")]":
                    depth = max(0, depth - 1)
                elif depth == 0 and re.match(r"\bby\b", body[i:]):
                    prev_ok = i == 0 or not (body[i - 1].isalnum() or body[i - 1] == "_")
                    if prev_ok:
                        by_idx = i
                        break
                i += 1
            agg_part = body[:by_idx].strip() if by_idx >= 0 else body
            by_part = body[by_idx + 2:].strip() if by_idx >= 0 else ""

            seen_declared = set()
            next_scope = set()

            for item in split_top_level(agg_part, ","):
                decls, rhs = parse_item_target_and_rhs(item)
                for d in decls:
                    if d in seen_declared:
                        errors.append(f"duplicate column declaration '{d}' in 'summarize' on table '{tbl}' (KS171)")
                    seen_declared.add(d)
                fn_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(", rhs)
                if not fn_m or fn_m.group(1).lower() not in AGG_FUNCTIONS:
                    called_fns = {fn.lower() for fn in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", rhs)}
                    if not (called_fns & AGG_FUNCTIONS):
                        errors.append(f"non-aggregation expression '{item[:60]}' inside 'summarize' on table '{tbl}'")
                for tok in extract_expr_identifiers(rhs):
                    if tok in deprecated_cols and tok not in in_scope:
                        errors.append(f"deprecated column '{tok}' on '{tbl}' (use '{deprecated_cols[tok]}')")
                        continue
                    if (
                        tok.lower() in KQL_KEYWORDS
                        or tok in in_scope
                        or tok in let_names
                        or tok in all_tables
                        or tok.startswith("_")
                    ):
                        continue
                    errors.append(f"unknown column '{tok}' on table '{tbl}' in 'summarize' stage")
                if decls:
                    next_scope.update(decls)
                else:
                    next_scope |= extract_arg_max_cols(rhs)
                    if fn_m:
                        next_scope.add(fn_m.group(1) + "_")

            for item in split_top_level(by_part, ","):
                decls, rhs = parse_item_target_and_rhs(item)
                for tok in extract_expr_identifiers(rhs):
                    if tok in deprecated_cols and tok not in in_scope:
                        errors.append(f"deprecated column '{tok}' on '{tbl}' (use '{deprecated_cols[tok]}')")
                        continue
                    if (
                        tok.lower() in KQL_KEYWORDS
                        or tok in in_scope
                        or tok in let_names
                        or tok in all_tables
                        or tok.startswith("_")
                    ):
                        continue
                    errors.append(f"unknown column '{tok}' on table '{tbl}' in 'summarize by' stage")
                next_scope.update(decls)
                if not decls:
                    bm = re.match(r"^bin\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)", rhs)
                    if bm:
                        next_scope.add(bm.group(1))
            in_scope = next_scope

        elif op == "project-away":
            for item in split_top_level(body, ","):
                in_scope.discard(item)

        elif op == "project-rename":
            for item in split_top_level(body, ","):
                decls, rhs = parse_item_target_and_rhs(item)
                in_scope.discard(rhs)
                in_scope.update(decls)

        elif op == "mv-expand":
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", body)
            if m:
                in_scope.add(m.group(1))

    return errors


def check_custom_detection(headers: dict[str, str], code: str, tables_found: list[str]) -> list[str]:
    errors: list[str] = []
    if headers.get("SEVERITY") not in {"Informational", "Low", "Medium", "High"}:
        errors.append("custom detection severity must be Informational, Low, Medium or High")
    if len(tables_found) != 1:
        errors.append(f"custom detection must reference exactly 1 table, found {tables_found}")
    if re.search(r"\|\s*(take|limit)\s+\d+\s*$", code.strip()):
        errors.append("custom detection must not end with take/limit")

    stages = [s.strip() for s in split_top_level(code, "|") if s.strip()]
    for st in stages:
        if re.match(r"^where\b", st, re.I):
            if re.search(r"\bTimestamp\b", st) and re.search(r"\b(ago|now|datetime|between)\b", st):
                errors.append("custom detection must not hardcode a Timestamp filter (Defender prefilters by lookback)")

    freq = headers.get("FREQUENCY", "")
    if "NRT" in freq.upper() or "CONTINUOUS" in freq.upper():
        if re.search(r"\bdynamic\s*\(", code):
            errors.append("Continuous (NRT) custom detection cannot use dynamic() literals")
        if re.search(r"\bin~|\b(has_any|join|union|externaldata)\b", code):
            errors.append("Continuous (NRT) custom detection uses unsupported NRT operator (has_any/in~/join/union/externaldata)")

    final_proj_stage = None
    for st in reversed(stages):
        if re.match(r"^(project|summarize)\b", st, re.I) and not re.match(r"^project-(away|reorder)\b", st, re.I):
            final_proj_stage = st
            break

    if final_proj_stage:
        if not re.search(r"\bTimestamp\b", final_proj_stage):
            errors.append("custom detection final output must project Timestamp")
        if not re.search(r"\bReportId\b", final_proj_stage):
            errors.append("custom detection final output must project ReportId")
        if tables_found:
            tbl = tables_found[0]
            if tbl in MDE_TABLES:
                if not re.search(r"\bDeviceId\b", final_proj_stage):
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
                if not any(re.search(rf"\b{c}\b", final_proj_stage) for c in entity_cols):
                    errors.append(f"custom detection on {tbl} must project an entity identifier column")
    return errors


def verify_file(path: pathlib.Path, schema: dict) -> list[str]:
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(ROOT).as_posix()
    is_cd = rel.startswith("custom-detections/")
    errors: list[str] = []

    for bad_ch, desc in FORBIDDEN_CHARS.items():
        if bad_ch in text:
            errors.append(f"contains forbidden character: {desc}")

    headers = parse_header(text)
    if is_cd:
        required_headers = ["DETECTION", "MITRE ATT&CK", "PURPOSE", "FREQUENCY", "SEVERITY", "IMPACTED ASSETS", "TABLES"]
    else:
        required_headers = ["HUNT", "MITRE ATT&CK", "PURPOSE", "TYPE", "TABLES"]
    for h in required_headers:
        if h not in headers or not headers[h]:
            errors.append(f"missing required header '// {h}:'")

    if re.search(r"\{[A-Z][A-Za-z0-9_]*(?::[A-Za-z0-9_]+)?\}", text):
        errors.append("contains unresolved Sentinel workbook parameter placeholder '{...}'")
    if re.search(r"@@[A-Z]+:[A-Za-z0-9_]+@@", text):
        errors.append("contains unresolved generator placeholder '@@...@@'")

    errors.extend(check_re2_regexes(text))

    code = strip_strings_and_comments(text)
    errors.extend(check_balanced_brackets(code))
    errors.extend(check_duplicate_stage_declarations(code))

    if re.search(r"\bcontains\b|\bcontains_cs\b|!contains\b", code):
        errors.append("uses 'contains' operator (use has/has_any/=~ instead)")
    if re.search(r"\bproject\s*\*", code):
        errors.append("uses 'project *'")
    if re.search(r"\bTimeGenerated\b", code):
        errors.append("references 'TimeGenerated' (Defender Advanced Hunting uses 'Timestamp')")

    for old_tbl, new_tbl in schema["deprecatedTables"].items():
        if re.search(rf"\b{old_tbl}\b", code):
            errors.append(f"uses deprecated table '{old_tbl}' (replaced by '{new_tbl}')")
    for s_tbl in SENTINEL_ONLY_TABLES:
        if re.search(rf"\b{s_tbl}\b", code):
            errors.append(f"uses Sentinel-only table '{s_tbl}'")

    let_names = set(re.findall(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", code))
    valid_tables = set(schema["tables"].keys())
    referenced_tables = sorted(
        {t for t in valid_tables if re.search(rf"\b{t}\b", code)}
    )
    if not referenced_tables:
        errors.append("references no recognized Defender XDR Advanced Hunting table")

    if "TABLES" in headers:
        declared = sorted({t.strip() for t in headers["TABLES"].split(",") if t.strip()})
        if declared != referenced_tables:
            errors.append(f"// TABLES header {declared} does not match referenced tables {referenced_tables}")

    deprecated_by_table = schema.get("deprecatedColumns", {})
    for tbl, block in extract_table_blocks(code, valid_tables):
        tbl_cols = set(schema["tables"][tbl]["columns"].keys())
        errors.extend(
            check_table_columns(
                tbl,
                block,
                tbl_cols,
                deprecated_by_table.get(tbl, {}),
                let_names,
                valid_tables,
            )
        )

    if is_cd:
        errors.extend(check_custom_detection(headers, code, referenced_tables))
    else:
        if not re.search(r"\bTimestamp\b", code):
            errors.append("interactive hunting query does not reference 'Timestamp'")
        if not re.search(r"\|\s*(take|limit)\s+\d+\s*$", code.strip()):
            errors.append("interactive hunting query must end with 'take <N>' or 'limit <N>'")

    return errors


def check_indicator_source(csv_path: pathlib.Path, snapshot: dict) -> list[str]:
    raw = csv_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != snapshot["sourceSha256"]:
        return ["indicator CSV checksum differs from the pinned source"]
    rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
    eligible = {(r["type"], r["value"].lower()) for r in rows
                if not r["review_by"] or r["review_by"] >= snapshot["reviewedOn"]}
    return [f"{name}: {value} absent, wrong type, or overdue on the snapshot date"
            for name, kind in INDICATOR_TYPES.items() for value in snapshot["lists"][name]
            if (kind, value) not in eligible]


def check_indicator_copies(path: pathlib.Path, text: str, snapshot: dict) -> list[str]:
    lists = snapshot["lists"]
    errors = []
    for name in INDICATOR_TYPES:
        for m in re.finditer(rf"(?m)^let\s+{name}\s*=\s*", text):
            arr = re.match(r"dynamic\(\s*(\[[^]]*\])\s*\)\s*;", text[m.end():])
            if not arr or json.loads(arr[1]) != lists[name]:
                errors.append(f"{name} differs from reported-indicators.json")
    if path.name.startswith("CD-06_"):
        ips = re.search(r"\bRemoteIP in \(([^)]*)\)", text)
        if not ips or json.loads("[" + ips[1] + "]") != lists["ReportedInfraIPs"]:
            errors.append("CD-06 IP list differs from reported-indicators.json")
        # Compare the host portion as well as both boundaries; an unanchored list is not equivalent.
        prefix = r"(?i)^(?:[a-z][a-z0-9+.\-]*://)?(?:[^/@?#\s]*@)?(?:[a-z0-9_\-]+\.)*(?:"
        suffix = r")\.?(?::[0-9]+)?(?:[/?#]|$)"
        patterns = [prefix + "|".join(v.replace(".", r"\.") for v in group) + suffix
                    for group in (lists["ReportedInfraDomains"], snapshot["callbackServiceDomains"])]
        if re.findall(r'(?m)^\s*or RemoteUrl matches regex @"([^"]+)"\s*$', text) != patterns:
            errors.append("CD-06 host expressions differ from reviewed domains or hostname boundaries")
    if path.name.startswith("CD-07_"):
        if re.findall(r'\bSHA256\s*=~\s*"([^"]+)"', text) != lists["ReportedFileHashes"]:
            errors.append("CD-07 hash list differs from reported-indicators.json")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--indicator-source", type=pathlib.Path,
                        help="Also verify the defaults against a local copy of the pinned upstream indicators.csv")
    args = parser.parse_args()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    indicators = json.loads(INDICATOR_PATH.read_bytes())
    kql_files = sorted(ROOT.rglob("*.kql"))
    if not kql_files:
        print("No .kql files found under advanced-hunting/.")
        return 1

    total_errors = 0
    if args.indicator_source:
        issues = check_indicator_source(args.indicator_source, indicators)
        for issue in issues:
            print(f"FAIL {issue}")
        total_errors += len(issues)
    for f in kql_files:
        errs = verify_file(f, schema)
        try:
            errs.extend(check_indicator_copies(f, f.read_text(encoding="utf-8"), indicators))
        except json.JSONDecodeError as exc:
            errs.append(f"invalid inline indicator list: {exc.msg}")
        rel = f.relative_to(ROOT).as_posix()
        if errs:
            print(f"FAIL {rel}")
            for e in errs:
                print(f"  - {e}")
            total_errors += len(errs)
        else:
            print(f"PASS {rel}")

    print(
        f"\nStatically checked {len(kql_files)} queries against {len(schema['tables'])} bundled table definitions "
        f"(docs updated {schema['docsUpdatedAt']}): {total_errors} error(s)."
    )
    return 1 if total_errors else 0


if __name__ == "__main__":
    sys.exit(main())
