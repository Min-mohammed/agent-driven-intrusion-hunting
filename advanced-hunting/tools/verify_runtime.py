#!/usr/bin/env python3
"""Run the Defender query catalog in a disposable, offline Kusto Emulator."""

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone


ROOT = Path(__file__).resolve().parents[1]
IMAGE = ("mcr.microsoft.com/azuredataexplorer/kustainer-linux@sha256:"
         "5e754cb3edf3b814fd174025139a21ec9564aa686b241b1b6c2e68547afefecf")
DB = "NetDefaultDB"
TYPES = {"integer": "int", "boolean": "bool", **{v: v for v in
         ("string", "bool", "datetime", "dynamic", "int", "long", "real", "guid", "timespan")}}
HASH_FIXTURE = "49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068"
SECOND_HASH = "3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4"


def docker(*args, data=None, timeout=30):
    p = subprocess.run(["docker", *args], input=data, encoding="utf-8", errors="replace",
                       capture_output=True, timeout=timeout, check=False)
    if p.returncode:
        raise RuntimeError(f"docker {args[0]}: {p.stderr.strip()[:500]}")
    return p.stdout.strip()


def doctor():
    if os.environ.get("DOCKER_HOST"):
        raise ValueError("Unset DOCKER_HOST; select a local Docker context.")
    host = docker("context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}')
    if not host.startswith(("npipe:////./pipe/", "unix:///")):
        raise ValueError("This runner requires a local Docker socket.")
    image_id = docker("image", "inspect", "--format", "{{.Id}}", IMAGE)
    print(f"Local Docker; cached emulator {image_id}", flush=True)
    return image_id


def request(container, csl, *, management=False):
    path = "/v1/rest/mgmt" if management else "/v2/rest/query"
    raw = docker("exec", "-i", container, "curl", "--silent", "--show-error", "--max-time",
                 "45", "--noproxy", "*", "-H", "Content-Type: application/json",
                 "--data-binary", "@-", "--write-out", "\n%{http_code}", "http://127.0.0.1:8080" + path,
                 data=json.dumps({"db": DB, "csl": csl}), timeout=50)
    body, _, code = raw.rpartition("\n")
    try:
        result = json.loads(body)
    except ValueError as exc:
        raise ValueError(f"{path} HTTP {code}, non-JSON: {body[:500]!r}") from exc
    if isinstance(result, dict) and "error" in result:
        error = result["error"]
        raise ValueError(str(error.get("@message") or error.get("message") or error)[:1500])
    if code != "200":
        raise ValueError(f"{path} HTTP {code}: {str(result)[:500]}")
    if management:
        if not isinstance(result, dict) or not result.get("Tables"):
            raise ValueError("Missing management result")
        return
    if not isinstance(result, list):
        raise ValueError("Missing v2 dataset")
    completion = [f for f in result if f.get("FrameType") == "DataSetCompletion"]
    if (len(completion) != 1 or completion[0].get("HasErrors") is not False
            or completion[0].get("Cancelled") is not False):
        raise ValueError("Incomplete, failed or cancelled query: " + str(completion)[:1000])
    for frame in result:
        if frame.get("TableKind") == "QueryCompletionInformation":
            cols = [c["ColumnName"] for c in frame["Columns"]]
            for row in frame["Rows"]:
                info = dict(zip(cols, row))
                if isinstance(info.get("Severity"), int) and info["Severity"] <= 3:
                    raise ValueError(f"Engine warning/error: {info.get('StatusDescription', info)}")
    primaries = [f for f in result if f.get("TableKind") == "PrimaryResult"]
    if len(primaries) != 1 or not primaries[0].get("Columns"):
        raise ValueError("Expected one primary result with a schema")
    table = primaries[0]
    return [c["ColumnName"] for c in table["Columns"]], table["Rows"]


def inventory():
    files = sorted(ROOT.rglob("*.kql"))
    catalog = re.findall(r"^\|\s*((?:AH|CD)-[\w-]+)\s*\|\s*\[[^]]+\]\(([^)]+)\)",
                         (ROOT / "README.md").read_text(encoding="utf-8"), re.M)
    expected = {(f.stem.split("_")[0], f.relative_to(ROOT).as_posix()) for f in files}
    if not files or len(catalog) != len(files) or len({i for i, _ in catalog}) != len(files) or set(catalog) != expected:
        raise ValueError("README catalog and .kql files are not one-to-one")
    return files


def seed(container, schema):
    for table, entry in schema.items():
        names = [table, *entry["columns"]]
        if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n) for n in names):
            raise ValueError(f"Invalid schema identifier in {table}")
        columns = ", ".join(f"['{c}']:{TYPES[t]}" for c, t in entry["columns"].items())
        try:
            request(container, f".create table {table} ({columns})", management=True)
        except ValueError as exc:
            raise ValueError(f"Creating {table}: {exc}") from exc

    # These are inert telemetry rows; even literal values from the indicator lists are never contacted.
    now = datetime.now(timezone.utc)
    graph = []
    for n, (token, address, status) in enumerate((
        ("positive", "192.0.2.1", "200"), ("positive", "192.0.2.2", "204"),
        ("single", "192.0.2.5", "200"), ("single", "192.0.2.5", "200"),
        ("denied", "192.0.2.6", "200"), ("denied", "192.0.2.7", "403"),
        ("mixed", "192.0.2.8", "200"), ("mixed", "2001:db8::8", "200"),
    )):
        graph.append(dict(UniqueTokenIdentifier=token, IpAddress=address, ResponseStatusCode=status,
                          AccountObjectId="00000000-0000-4000-8000-000000000001",
                          ReportId=f"fixture-{n}", Timestamp=(now - timedelta(minutes=10-n)).isoformat()))

    def device(report_id, action, **fields):
        return dict(DeviceId="fixture-device", DeviceName="fixture.invalid", ReportId=report_id,
                    ActionType=action, Timestamp=now.isoformat(), **fields)

    def signin(label, agent):
        return dict(Timestamp=now.isoformat(), ReportId=label, UserAgent=agent, IPAddress="192.0.2.10")

    fixtures = {
        "GraphAPIAuditEvents": graph,
        "DeviceProcessEvents": [
            device(1, "ProcessCreated", FileName="fixture.exe", ProcessCommandLine="MARKER123"),
            device(2, "ProcessCreated", FileName="cmd.exe", InitiatingProcessFileName="w3wp.exe"),
            device(3, "ProcessCreated", FileName="nmap.exe", InitiatingProcessFileName="claude.exe"),
            device(4, "ProcessCreated", FileName="fixture.exe", ProcessCommandLine="TSEC_AGENT_TOKEN"),
            device(7, "ProcessCreated", FileName="fixture.exe", SHA256=HASH_FIXTURE),
            device(101, "ProcessCreated", FileName="ordinary.exe"),
        ],
        "DeviceFileEvents": [
            device(5, "FileCreated", FileName="fixture.aspx", InitiatingProcessFileName="w3wp.exe"),
            device(105, "FileCreated", FileName="fixture.txt", InitiatingProcessFileName="ordinary.exe"),
            device(201, "FileCreated", FileName="unmatched.txt", FolderPath="/other",
                   InitiatingProcessSHA256=HASH_FIXTURE, InitiatingProcessFileName="parent-only.exe",
                   InitiatingProcessFolderPath="/parents", InitiatingProcessCommandLine="parent only"),
            device(202, "FileCreated", FileName="both.txt", FolderPath="/files", SHA256=HASH_FIXTURE,
                   InitiatingProcessSHA256=SECOND_HASH, InitiatingProcessFileName="both-parent.exe",
                   InitiatingProcessFolderPath="/parents", InitiatingProcessCommandLine="both parent"),
        ],
        "DeviceNetworkEvents": [
            device(6, "ConnectionFailed", RemoteIP="144.172.64.60"),
            device(106, "ConnectionFailed", RemoteIP="192.0.2.10"),
            device(206, "ConnectionSuccess", RemoteUrl="webhook.site"),
            device(207, "ConnectionAttempt", RemoteUrl="https://Demo.WEBHOOK.site.:443/test"),
            device(208, "ConnectionSuccess", RemoteUrl="staging.artex.lol"),
            device(209, "ConnectionSuccess", RemoteUrl="webhook.site.example.invalid"),
            device(210, "ConnectionSuccess", RemoteUrl="https://example.invalid/path/webhook.site"),
            device(211, "ConnectionSuccess", RemoteUrl="notwebhook.site"),
            device(212, "ConnectionSuccess", RemoteUrl="https://webhook.site@example.invalid/"),
            device(213, "ConnectionSuccess", RemoteUrl="example.invalid",
                   InitiatingProcessCommandLine="fixture mentions webhook.site"),
            device(214, "ConnectionSuccess", RemoteIP="199.19.77.84", RemoteUrl="vietnam852.com"),
            device(215, "ConnectionSuccess", RemoteIP="212.11.64.250"),
        ],
        "EntraIdSpnSignInEvents": [signin("fixture-8", "artexbot"), signin("ordinary-8", "generic")],
        "EntraIdSignInEvents": [signin("fixture-10", "artexbot"), signin("ordinary-10", "generic")],
    }
    counts = {}
    for table, records in fixtures.items():
        buffer = io.StringIO(newline="")
        csv.DictWriter(buffer, list(schema[table]["columns"]), lineterminator="\n").writerows(records)
        request(container, f".ingest inline into table {table} <|\n" + buffer.getvalue(), management=True)
        counts[table] = len(records)
        if request(container, table + " | count")[1] != [[len(records)]]:
            raise ValueError(f"{table}: synthetic ingestion count does not match fixture")
    return counts


def check_rows(qid, columns, rows, schema, fixtures):
    if qid.startswith("CD-"):
        required = {"Timestamp", "ReportId"}
        if int(qid[3:]) <= 7:
            required.add("DeviceId")
        if not required <= set(columns):
            raise ValueError(f"Missing event keys: {sorted(required - set(columns))}")
        if qid != "CD-09":
            n = int(qid[3:])
            expected = ["6", "206", "207", "208"] if n == 6 else [str(n) if n <= 7 else f"fixture-{n}"]
            actual = sorted(str(row[columns.index("ReportId")]) for row in rows)
            if actual != sorted(expected):
                raise ValueError(f"Expected fixture events {expected}, got {actual}")
    if qid == "AH-T0-01":
        counts = {r[columns.index("Table")]: r[columns.index("Rows In Lookback")] for r in rows}
        if len(rows) != len(schema) or counts != {t: fixtures.get(t, 0) for t in schema}:
            raise ValueError("Readiness coverage does not match the seeded and empty tables")
        for r in rows:
            t, state = r[columns.index("Table")], r[columns.index("Coverage")]
            if t not in fixtures and state != ("No snapshot rows observed" if t == "IdentityInfo"
                                               else "No rows observed in lookback"):
                raise ValueError(f"{t}: empty fixture misclassified as {state!r}")
    if qid == "CD-09":
        hits = [(r[columns.index("UniqueTokenIdentifier")], r[columns.index("ReportId")],
                 r[columns.index("IpCount")]) for r in rows]
        if hits != [("positive", "fixture-1", 2)]:
            raise ValueError(f"Wrong CD-09 matches or wrong source event: {hits}")
    if qid == "AH-T8-02":
        def strings(value):
            return frozenset(json.loads(value) if isinstance(value, str) else value)
        actual = {(r[columns.index("MatchedHash")], r[columns.index("MatchField")]):
                  (r[columns.index("Events")], *(strings(r[columns.index(c)]) for c in ("Files", "Folders", "Cmds")))
                  for r in rows}
        expected = {
            (HASH_FIXTURE, "SHA256"): (2, {"fixture.exe", "both.txt"}, {"/files"}, set()),
            (HASH_FIXTURE, "InitiatingProcessSHA256"): (1, {"parent-only.exe"}, {"/parents"}, {"parent only"}),
            (SECOND_HASH, "InitiatingProcessSHA256"): (1, {"both-parent.exe"}, {"/parents"}, {"both parent"}),
        }
        if actual != expected or len(rows) != len(expected):
            raise ValueError(f"Hash matches lost or assigned to the wrong file: {actual}")


def run(container, report, files):
    for _ in range(60):
        try:
            if request(container, "print Ready=1") == (["Ready"], [[1]]):
                break
        except (RuntimeError, ValueError):
            pass
        time.sleep(2)
    else:
        raise RuntimeError("Emulator did not return the readiness sentinel")
    schema_file = ROOT / "tools" / "defender-xdr-schema.json"
    schema = json.loads(schema_file.read_bytes())["tables"]
    report["schema_sha256"] = hashlib.sha256(schema_file.read_bytes()).hexdigest()
    fixtures = seed(container, schema)
    report["fixture_rows"] = fixtures
    for file in files:
        raw = file.read_bytes()
        qid = file.stem.split("_")[0]
        entry = {"path": file.relative_to(ROOT).as_posix(), "sha256": hashlib.sha256(raw).hexdigest()}
        report["queries"].append(entry)
        try:
            columns, rows = request(container, raw.decode("utf-8-sig"))
            entry.update(engine="pass", rows=len(rows), columns=columns)
            check_rows(qid, columns, rows, schema, fixtures)
            entry["status"] = "pass"
        except (ValueError, KeyError) as exc:
            entry.update(status="fail", error=str(exc))
        print(f"{entry['status'].upper()} {qid} {entry.get('error', '')}", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--doctor", action="store_true", help="Check local context, image and catalog only")
    p.add_argument("--accept-eula", action="store_true", help="Accept Microsoft's emulator EULA for this run")
    p.add_argument("--report", type=Path, help="New evidence JSON path (existing files are not replaced)")
    args = p.parse_args()
    if not args.doctor and not (args.accept_eula and args.report):
        p.error("run --doctor, or supply both --accept-eula and --report")
    image_id = doctor()
    files = inventory()
    print(f"Catalog: {len(files)} files", flush=True)
    if args.doctor:
        return 0
    report = {"utc": datetime.now(timezone.utc).isoformat(), "image": IMAGE, "image_id": image_id,
              "surface": "local Kusto Emulator; synthetic only; no Defender tenant", "expected": len(files),
              "queries": [], "removed_containers": [], "complete": False}
    with args.report.open("x", encoding="utf-8") as evidence:
        try:
            # Bound emulator cache growth; never reuse an existing instance.
            for start in range(0, len(files), 12):
                container = docker("run", "--pull=never", "-d", "--network", "none", "--read-only",
                                   "--memory", "4g", "--cpus", "2", "--pids-limit", "512", "--cap-drop",
                                   "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,size=64m",
                                   "--tmpfs", "/kusto/tmp:rw,size=768m", "--tmpfs", "/kustodata:rw,size=1g",
                                   "--tmpfs", "/root:rw,size=128m", "-e", "ACCEPT_EULA=Y", IMAGE,
                                   "-baseFolder:/kustodata", "-traceFolder:/kusto/tmp")
                try:
                    run(container, report, files[start:start + 12])
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                    report["blocked"] = str(exc)
                    report["container_state"] = docker("inspect", "-f", "{{json .State}}", container)
                    raise
                finally:
                    docker("rm", "-fv", container)
                    report["removed_containers"].append(container)
            report["complete"] = True
        finally:
            json.dump(report, evidence, indent=2)
            evidence.write("\n")
    return int(any(e["status"] != "pass" for e in report["queries"]))


if __name__ == "__main__":
    sys.exit(main())
