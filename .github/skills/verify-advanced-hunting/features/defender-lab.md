# Read-only Defender acceptance test

## Sub-features
Portal query execution, tenant-specific data coverage, custom detection wizard settings.

## How to get to it (user POV)
In an explicitly approved non-production tenant with synthetic telemetry, open **Microsoft Defender > Hunting > Advanced hunting**. Do not copy tokens or telemetry into a public issue or this repository.

## Driving it with the portal
1. Record the revision, UTC test window and available products. Open each catalog file separately, paste the exact contents, and select **Run query**. Start with `AH-T0-01`. Test the shipping defaults first; record edited-input runs separately.
2. Record one row per file: `query ID | file hash | UTC | OK / ERROR / BLOCKED | row count | sanitized warning or error`. An unavailable table or missing permission is **blocked**, not a pass. Track partial results and timeouts separately.
3. For each of the ten detection bodies, verify the returned event keys. With appropriate lab permissions, preview **Create detection rule**. For the six Continuous (NRT) candidates remove the seven comment lines as documented and rerun before checking the frequency, severity and entity mappings. For the four hourly rules use the file as shipped.
4. Cancel the wizard without saving, enabling response actions, or creating alerts. Record wizard acceptance separately from query execution. A saved-rule scheduling or alert-delivery test requires a separately approved lab deployment.

## Gotchas
The emulator has no Defender-specific planner, streaming service, licensing, RBAC, late-arriving production data or portal. Completing the offline test cannot turn any of these into a pass. A zero-row success is not a detection efficacy test.
