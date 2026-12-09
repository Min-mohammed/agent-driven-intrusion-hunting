# Local Kusto Emulator Replay Harness (Option A)

Replay exported Microsoft Sentinel Log Analytics (`law-mizan-soc/*.jsonl.gz`) and Defender XDR Advanced Hunting (`defender-xdr/hunting/*.jsonl.gz`) datasets locally inside Azure Data Explorer Kusto Emulator (`kustainer-linux`) at zero Azure ingestion cost, with original timestamps and native Sentinel table names.

## Prerequisites

- Docker Desktop on x64 Linux containers (`docker info`)
- Python 3.10+ (standard library only, no pip packages required)
- For `AIR-DS-2026-001`, a free Hugging Face account that has accepted the CC BY-NC 4.0 dataset terms at `https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain`

## 1. Start the local Kusto Emulator container

```powershell
$dataDir = "$env:USERPROFILE\.kusto-replay-data"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
docker run -d --name sentinel-kusto-replay -e ACCEPT_EULA=Y -m 4G -p 127.0.0.1:8080:8080 -v "${dataDir}:/kustodata" mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
```

## 2. Run the built-in synthetic smoke test

Verifies that all Logs `.kql` queries in `queries/` compile and execute in real Kusto Engine and that key detections fire on synthetic test events:

```powershell
python tools\kusto-replay\replay_kusto.py --repo . --smoke
```

## 3. Replay `AIR-DS-2026-001` ("ARTEX vs Mizan Chain")

Download only the `Azure Logs/` folder (~1 GB compressed):

```powershell
hf download r3nzsec/air-ds-2026-001-artex-mizan-chain --type dataset --revision main --include "Azure Logs/*" --local-dir AIR-DS-2026-001
```

Ingest all `law-mizan-soc` and `defender-xdr/hunting` tables (automatically mapping Defender XDR `Timestamp` to `TimeGenerated` and creating empty stubs for tables absent from the dataset) and execute every workbook query over the attack window:

```powershell
python tools\kusto-replay\replay_kusto.py `
  --repo . `
  --data-dir "AIR-DS-2026-001\Azure Logs" `
  --run-workbook `
  --start "2026-12-06T18:30:00Z" `
  --end "2026-12-07T00:30:00Z"
```

Results are written to `%USERPROFILE%\.kusto-replay-data\reports\replay-report.md` and `replay-report.json`.

## Scope and licensing notes

- The 3 Azure Resource Graph (`.arg.kql`) and 1 Azure Resource Manager (`.arm.kql`) queries require live Azure control-plane APIs and are skipped during log replay.
- `AIR-DS-2026-001` is licensed under CC BY-NC 4.0 (research, teaching, and personal study). Commercial or consulting use requires a separate license from the dataset author.
- Keep `AIR-DS-2026-001` data strictly in local isolated containers. Never upload lab credentials or session cookies to a production Sentinel workspace.
