# Triage custom detection matches

## Sub-features
Scheduled rule query bodies, Continuous (NRT) candidates, event-to-alert identity.

## How to get to it (user POV)
Open a rule in the [custom detection catalog](../../../../advanced-hunting/custom-detections/README.md); inspect the frequency, impacted assets and source table.

## Driving it with the emulator
Run the runtime command in [the skill](../SKILL.md). Each rule must return exactly its expected positive events with `Timestamp` and `ReportId`; endpoint rules must also return `DeviceId`. CD-06 has four positives: a listed IP, a bare callback hostname, a callback subdomain in a URL, and a reported hostname. Near-miss suffixes, path/user-info/command-line mentions, and withdrawn indicators must not match. One positive is a failed connection, not an established session. CD-09 must return the latest event of the two-successful-address token and exclude the single-address, failed-request and mixed-family controls.

## Gotchas
All fixtures are records, not actions: no binaries run, no sign-ins occur, and no indicator host is contacted. These controls demonstrate selected predicates, not false-positive rates, attribution, NRT eligibility, scheduling or alert delivery.
