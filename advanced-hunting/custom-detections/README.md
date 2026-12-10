# Deploy the ARTEX custom detection rules

These 10 queries are Microsoft Defender XDR custom detection rules. Each rule watches one Advanced Hunting table for ARTEX execution, agent tooling, or a reported callback.

The marker values are the workbook defaults. Do not put `{WorkbookParam}` placeholders back into these files. Defender Advanced Hunting does not resolve them.

## Paste a rule into the wizard

1. From the repo root, run `python advanced-hunting\tools\verify_queries.py`. Paste a rule only after that file shows PASS.
2. Open the Microsoft Defender portal.
3. Open Hunting, then Advanced hunting. Paste one query and run it. Select **Create detection rule**. You can also open Custom detection rules and select **Create detection rule**.
4. Set the alert title, severity, category, and MITRE techniques from the seven-line header in that file.
5. Map the impacted entity from the columns in the rule table below.
6. Choose the frequency from that same table.
7. Set the rule scope, then save.

Microsoft Learn documents the frequency limits and the Continuous (NRT) operator list on the page Create custom detection rules in Microsoft Defender XDR. The page is https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules.

## Strip comments for Continuous (NRT)

Continuous (NRT) means near real time. Microsoft does not allow comments in a Continuous (NRT) rule. The query must reference one table. It cannot use `join`, `union`, or `externaldata`. It can use only operators from the supported transformation list. That list includes `has`, `in`, `=~`, `startswith`, `endswith`, and `matches regex`. It does not include `has_any` or `in~`.

CD-01, CD-02, CD-04, CD-05, CD-06, and CD-07 use that smaller operator set. They do not use `let`. Delete the first seven lines in the portal before you select Continuous (NRT). Those lines are the `// DETECTION` header. The next line is the table name. Keep the header in the file. The verifier reads it.

Hourly rules can keep the header. They can also use `has_any`, `in~`, and `summarize`. CD-03, CD-08, CD-09, and CD-10 are hourly. `EntraIdSpnSignInEvents`, `GraphAPIAuditEvents`, and `EntraIdSignInEvents` do not support Continuous (NRT) in the schema checked on 2026-12-05. CD-03 stays hourly so agent CLI hits are reviewed on a schedule instead of paging continuously.

Only generally available columns support Continuous (NRT). These rules stay on columns in the schema checked on 2026-12-05, including `DeviceId`, `Timestamp`, and `ReportId`.

## Do not filter Timestamp

Do not add `| where Timestamp > ago(...)` or any other `Timestamp` filter. Defender evaluates `ingestion_time()`, not `Timestamp`, so a late event can still fall inside the lookback. A `Timestamp` filter can drop that event. The pack verifier also rejects the filter. Do not end a rule with `take` or `limit`.

Defender fixes the lookback from the frequency when the rule reads Defender XDR tables. An hourly rule looks back four hours. A rule that runs every three hours looks back 12 hours. A rule that runs every 12 hours looks back 48 hours. A rule that runs every 24 hours looks back 30 days.

CD-09 is hourly, so it only sees a Graph token reused inside four hours. To watch a longer window, schedule that rule every 24 hours. The lookback then becomes 30 days.

## Columns the wizard needs

Every rule returns `Timestamp` and `ReportId` from the same event. Device rules also return `DeviceId` and `DeviceName`.

CD-10 returns `AccountObjectId`, `AccountUpn`, `IPAddress`, `UserAgent`, `Application`, `ApplicationId`, and `EntraIdDeviceId`.

CD-08 returns `ServicePrincipalId`, `ServicePrincipalName`, `ApplicationId`, `IPAddress`, `UserAgent`, and `ResourceDisplayName`.

CD-09 returns `AccountObjectId`, `ServicePrincipalId`, `ApplicationId`, `UniqueTokenIdentifier`, `IpCount`, and `IpAddresses`. The summarize keeps the latest event with `(Timestamp, ReportId) = arg_max(Timestamp, ReportId)`. Graph stores the client address in `IpAddress`, not `IPAddress`. `ResponseStatusCode` is a string. The rule keeps calls whose status starts with `2`.

Map `DeviceId` as the Device impacted asset on CD-01 through CD-07. Defender XDR does not have a `Service Principal` impacted-asset entity type; on CD-08, map `ApplicationId` or `ServicePrincipalId` as an OAuth Application under Related Evidence (and `IPAddress` as IP Related Evidence). On CD-09, map `AccountObjectId` as the User impacted asset for delegated tokens and `ApplicationId` as OAuth Application Related Evidence. Map `AccountObjectId` as the User impacted asset on CD-10.

## Tuning already in the rules

CD-08 and CD-10 use the offensive tool user-agent list. They do not use generic clients such as curl, Firefox, or python-requests.

CD-01 matches the bare probe token `artx` only when the file name or command line starts with it. A free `has` on that token would match unrelated commands.

CD-09 suppresses a token seen from exactly one IPv4 and one IPv6 address to reduce dual-stack noise. Those addresses may belong to different clients; the suppression can hide real token reuse. Conversely, two addresses do not by themselves prove replay.

CD-02 alerts when any listed web worker starts a shell. A Node or Java parent that starts Python is included. CD-05 alerts when a web server process writes a script or a runnable file, including during an application deploy.

CD-06 matches a listed IP or the destination hostname in `RemoteUrl`, including true subdomains. For example, `demo.webhook.site` matches; `webhook.site.example.invalid` and a mention of `webhook.site` only in a path or process command line do not. It includes a separate list of shared callback and tunnel services, so an authorized tunnel can match. Check `ActionType`: a failed connection is an attempt, not a completed session.

## Rule catalog

The table lists the frequency, severity, MITRE techniques, and impacted asset for each rule.

| Rule | Frequency | Severity | MITRE ATT&CK | Impacted assets |
| --- | --- | --- | --- | --- |
| CD-01 ARTEX execution and probe markers | Continuous (NRT) | High | T1059, T1036 | Device |
| CD-02 Web worker spawning shell or post-exploitation tool | Continuous (NRT) | High | T1505.003, T1059.001, T1059.003, T1059.004 | Device |
| CD-03 AI agent CLI spawning offensive security tools | Hourly | High | T1059, T1046, T1588.002 | Device |
| CD-04 Offensive agent framework process artifacts | Continuous (NRT) | High | T1059, T1588.002, T1610 | Device |
| CD-05 Web server writing script or ARTEX tooling file | Continuous (NRT) | High | T1505.003, T1105, T1036 | Device |
| CD-06 Connection to reported infrastructure or a callback service | Continuous (NRT) | High | T1071, T1105 | Device |
| CD-07 Execution of a file matching a reported framework hash | Continuous (NRT) | High | T1204, T1059 | Device |
| CD-08 Service principal sign-in from reported infrastructure or tool user agent | Hourly | High | T1078.004, T1071 | Cloud Application (OAuth Application Related Evidence) |
| CD-09 Graph API token used from multiple IPs | Hourly | High | T1528, T1550.001 | User (delegated) / OAuth Application Related Evidence |
| CD-10 Entra sign-in with offensive tool user agent | Hourly | High | T1078.004, T1071 | User |
