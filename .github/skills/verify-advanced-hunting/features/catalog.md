# Browse and run the hunting catalog

## Sub-features
Catalog links, telemetry readiness, interactive hunts and IOC sweeps.

## How to get to it (user POV)
Open the [catalog](../../../../advanced-hunting/README.md). Start with `AH-T0-01`; open any linked `.kql` to get its full text.

## Driving it with the emulator
Run the doctor and both commands in [the skill](../SKILL.md). The runtime helper checks one-to-one catalog membership and sends each file to the query endpoint. The readiness result must contain one row per table and the exact seeded counts. Empty tables must not be reported as ingestion failures.

The hash sweep must distinguish the file/image from its initiating process. Require child-only, parent-only, and both-matching fixtures to retain the right hash, filename, folder, and command context. For indicator-source changes, also run the [pinned CSV comparison](../../../../advanced-hunting/README.md#static-schema-verification).

## Gotchas
Stored time windows, input lists, sort limits and product permissions affect what a hunt can show. Successful execution on mostly empty tables does not prove that each interactive hunt finds its intended behavior.
