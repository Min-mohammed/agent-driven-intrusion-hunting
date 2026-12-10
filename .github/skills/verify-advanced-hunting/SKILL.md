---
name: verify-advanced-hunting
description: "Verify the Defender Advanced Hunting query catalog before release: run every file in local Kusto, check synthetic rule matches, and distinguish those results from Defender portal validation."
---

# Verify the Advanced Hunting pack

## Launch and doctor

Run from the repository root with Python 3.10+ and local Docker using Linux x64 containers. The [runtime helper](../../../advanced-hunting/tools/verify_runtime.py) checks for its pinned Microsoft Kusto Emulator image without pulling anything:

```powershell
python advanced-hunting/tools/verify_runtime.py --doctor
```

Require `Local Docker` and the catalog count. If the image is missing, provision the exact `IMAGE` digest shown in the helper through an approved connection, then repeat the doctor. See [Microsoft's installation and license terms](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-install). Use `--accept-eula` only with the operator's agreement. No tenant, authentication, existing emulator, host port, or customer data is needed.

## Drive

```powershell
python advanced-hunting/tools/verify_queries.py
```

Require exit 0. Then choose a **new** evidence file outside the checkout:

```powershell
$report = Join-Path ([IO.Path]::GetTempPath()) ("ah-proof-" + [guid]::NewGuid() + ".json")
python advanced-hunting/tools/verify_runtime.py --accept-eula --report "$report"
```

The helper starts isolated instances, waits for `print Ready=1`, creates the 19 typed tables, inserts inert rows, and verifies the counts. It submits the actual file bodies, not rewritten queries or `take 0` wrappers. See the [feature map](./features/README.md) for what each check proves.

## Evidence and cleanup

Require exit 0, `complete: true`, one `pass` per catalog file, and no missing query IDs. The JSON contains query hashes, result columns, row counts, fixture counts, image digest and removed container IDs. No event rows are exported. The helper removes only instances it created; the report survives. To verify cleanup, `docker container inspect` on each recorded ID should report **No such container**. Different runs must use different report paths; run sequentially on memory-constrained machines.

A successful empty result proves execution, not detection performance. Report local engine results, synthetic matches, and tenant acceptance separately. Use the [Defender lab procedure](./features/defender-lab.md) only if the operator authorizes that separate step.
