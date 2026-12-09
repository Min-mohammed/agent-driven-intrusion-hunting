# Test plan

## 1. Import checks (15 minutes)

Do these in order. Each one isolates a class of problem.

| Step | Do | Expect | If not |
|---|---|---|---|
| 1 | Paste the gallery JSON into the Advanced Editor and Apply. | No JSON or schema error. Fourteen tabs, Start selected. | The message names the item. Send it back with the item name. |
| 2 | Save the workbook. | Saves without a size error. | The workbook JSON is ~2.4 MB (ARM template ~2.1 MB). No workbook size limit is documented and the ARM request limit is 4 MB, though template deployments have a 1 MB compressed resource limit. Use the Advanced Editor if ARM deployment is refused for size. |
| 3 | Leave every suspect parameter empty. Read the Start tab. | The banner under the parameters says "Suspect values loaded: 0 addresses or ranges ...". T0-01 lists about 40 tables with tier, days with data and a coverage bar. T0-09 draws a daily chart. No tile shows a red query error. | No banner sentence means the hidden parameter queries did not run. A red error on T0-01 means the workspace rejected the wide union. Note the message. |
| 4 | In Logs, run `SigninLogs \| where TimeGenerated > ago(30d) \| count` and compare with "Rows In Range" for SigninLogs with the hunt window on 30 days. | Same order of magnitude (the workbook window ends at the time the workbook loaded). | A much smaller number in the workbook means a default time scope is being applied to query items: tell us. |
| 5 | Open Overview, then each hunting tab, with parameters empty. | Every tile shows rows, the "No matching rows" message, or a yellow visibility-gap notice naming its tables. Indicator-driven tiles are empty. | Copy the error text and the tile ID. Most likely causes are listed in section 3. |
| 6 | Compare the gap notices with T0-01. | A notice appears only for tiles whose tables are all "Not ingested" or have no rows in the window. | A notice on a tile whose table has rows, or a missing notice, means the availability flags are wrong: send the tile ID and the T0-01 row. |
| 7 | On the Web or Identity tab select a row in any grid. | The drill-down at the bottom of the tab loads the hourly timeline for that row's key value. Select the row again: it clears. | If it stays on "Select a row ...", the selection did not reach the item outside the tab group. Tell us; use Investigate values meanwhile. |
| 8 | Paste three values on separate lines into Suspect IPs / CIDRs: one known address of your own (for example an office egress IP), one CIDR, one defanged address such as `203.0.113[.]10`. | The banner count changes to 3. On Sweep and investigate, T8-01 lists the three values with the brackets removed, T8-02 returns rows for your own address, and tiles with a "Matches Suspect List" column show the flag in color. | T8-01 empty with a non-zero banner count, or the reverse, means the parse result is not reaching the tiles. |
| 9 | Put the same address of your own into Allowlisted IPs / CIDRs. | The banner shows 1 allowlist entry. Fingerprint tiles that listed the address (for example T4-09 or T5-03) no longer do; T8-02 still does. | |
| 10 | Clear the allowlist. Type an account or application ID into Investigate values. | T8-00 says "Investigate values parameter" and the grids show only that value. Clear it: T8-00 goes back to the suspect values. | |
| 11 | Set Containment time to a time inside the window, keep the address from step 8. | T7-03 lists activity after that time. Clear the time: the "After Containment" columns say the time is not set. | |
| 12 | Start tab, pick a Key Vault in "Resource to inspect". | T0-06 lists its diagnostic settings. | If it errors, the ARM data source layout needs adjusting; the rest of the workbook is unaffected. |
| 13 | Deploy the ARM template to a test resource group. | The workbook appears under Workbooks, My workbooks in Microsoft Sentinel. | Template deployments have a 1 MB limit per resource after compression. If it is refused for size, use the Advanced Editor. |
| 14 | Open Overview with parameters empty. | OV-01 lists source addresses with a colored Severity, a Score and a Why column, or the no-rows message. | An error here is in the triage query only; the count tiles are separate. |
| 15 | On any hunting tab check a grid. | Severity is the first column and is colored. Roll-up grids are sorted Critical first. | No color means the grid formatter did not match the column: tell us. |
| 16 | With the address from step 8 in Suspect IPs / CIDRs, set IOC mode to Scope all tabs to suspect values. | The banner shows the mode. Fingerprint tiles on Web, Credentials, Identity, Azure and Data show only rows for that address. Set it back to Sweep tab only: the rows return. | Tiles that go empty although the address has rows in them in sweep mode: send the tile ID. |

## 2. Synthetic scenarios

Run these in a test subscription and a test web application that send logs to the workspace. They use ordinary administrative actions and harmless requests; nothing here needs offensive tooling. Wait 15 to 30 minutes for ingestion, then set the hunt window to the last 4 hours.

### Scenario A: web shell and config harvest

From one test address:

1. Request `/appsettings.json`, `/.env` and `/swagger.json` on three different host names that return 200 for at least one of them (place a harmless file with that name on a test site).
2. POST a small file to an upload path (for example `/upload`).
3. Create a test page named `diag.aspx` (or `.php`) that returns a short fixed text. Request it for the first time from the same address within two hours of the upload.
4. POST to that page 30 times within one minute.
5. Request it with `?cmd=whoami` and `?cmd=curl%20https://webhook.site/test` in the query string.
6. On the web server, as the application pool identity, have the test page run `cmd.exe /c whoami` (or run it from a test handler).

| Tile | Expect |
|---|---|
| T1-00 (Overview) | Config file tile, web shell name tile and command marker tile above zero. |
| FP-1 | The test address, three hosts, severity High. Critical if you also returned 200 on a path containing `/api/tokens`. |
| FP-3 | The upload followed by the first-seen `diag` page. |
| FP-4 | One burst minute with 30 posts. |
| FP-5 | Rows for the page with stages Reconnaissance and Exfiltration to capture service. |
| T2-01 | w3wp.exe starting cmd.exe on the test server (needs Defender for Endpoint, 4688 with command line, or Sysmon). |
| T6-02 | Windows for the test address, all in the "Under 10 KB" band. |
| T6-03 | Only if the server itself made the outbound request to the capture domain. |
| Drill-down | Select the FP-1 row: the timeline lists the web requests hour by hour. |

### Scenario B: service principal secret reuse and Key Vault burst

With a test application registration that has one expired and one valid client secret, and Get and List on secrets in three test vaults with diagnostic logging:

1. From an address the application has never used, request a token with the expired secret (expect AADSTS7000222) and then with a wrong secret (AADSTS7000215).
2. Request tokens with the valid secret for Key Vault, Azure Resource Manager, Microsoft Graph and Storage within fifteen minutes.
3. Read at least 20 secrets across the three vaults within 15 minutes, and attempt a read on a vault where the application has no rights.
4. Add a second secret to the application through the portal, then sign in with it.

| Tile | Expect |
|---|---|
| T3-00 (Overview) | Credential error tile and Key Vault denied tile above zero. |
| T3-09 | The application, failure then success, key ID of the valid secret. |
| T3-08 | The address with the reason "Secret failure and a success" (Medium). Repeat step 1 against three or more applications from the same address for the High and Critical reasons. |
| T4-01 | The application from the new address, reason "Address not seen for this application in baseline" (needs sign-ins for the application in the baseline window). |
| T4-03 | Peak of four resources in fifteen minutes. |
| T4-07 | The added secret as a credential row. A role assigned by an application, if you test one, carries the flag "Role assigned by an application". |
| T3-04 | The identity with 20 or more reads across three vaults, with secret names. |
| T3-05 | The new address for the identity. |
| T3-06 | Only if you generate ten or more denied requests. |
| T4-07 | "Credential added to application or service principal" for step 4. |
| T4-02 | After entering the application ID in Suspect app IDs: the first secret as "No matching audit event" or "Pre-existing", the second as "Added in range before first use". |
| T4-11 | After entering the application ID: token IDs issued, with use in Azure Resource Manager and Graph. |
| T8-02, T8-04 | After entering the application ID: sign-in, Key Vault, Azure and Graph sources in the hit matrix, and the sequence in the event list. |
| T7-03 | After setting Containment time before step 3: Key Vault reads and sign-ins listed. |
| Allowlist | Put the application ID into Allowlisted identities: T3-04, T3-09, T4-01 and T4-03 drop it; T4-02, T4-11, T7-03 and the T8 tiles keep it. |

### Scenario C: Run Command and storage key listing

With a test service principal that is Contributor on a test resource group holding two VMs and several storage accounts:

1. Invoke Run Command on both VMs with `hostname` as the script.
2. List keys on every storage account in the group (ten or more gives the clearest result).
3. With one of the keys, write a small blob and delete it immediately, then list containers and read 100 or more blobs within five minutes from one address.
4. Regenerate key1 on one account only.

| Tile | Expect |
|---|---|
| T2-00 (Overview) | Run Command tile above zero. |
| T2-04 | Two operations by the service principal, "Command Text: Not recorded in AzureActivity". |
| T2-05 | The script process from the handler folder on each VM, matched to the operation (needs Defender for Endpoint or 4688 with command line). |
| T3-10 | "Storage account keys or SAS", the service principal, the number of accounts. |
| T5-03 | Only if step 2 and other operations reach ten distinct operation names in one minute; listing keys alone is one operation name. |
| T6-05 | The write and delete pair with the gap in milliseconds. |
| T6-04 | The address with AccountKey authentication, list and read counts. |
| T7-04 | Every listed account. The account from step 4 shows "One regeneration after exposure"; the others show none. |
| T7-05 | Key1 creation time later than key2 on the account from step 4. |
| T5-01, T5-02 | After entering the service principal object ID in Suspect app IDs: the whole sequence. |

### Scenario D: build step, Kubernetes node mount, secret sweep and web mapping (version 6.1 detections)

With a test build runner that sends process events, a test AKS cluster whose audit categories go to resource-specific tables, a test source control organization and a test web application. Use names and values that are obviously fake.

1. On the runner, run `bash -c 'echo "$GITHUB_TOKEN" | base64 -w0'` and, separately, `bash -c 'printenv | base32'`. On a second host run `grep -ri MNEMONIC /tmp` and `pgrep -a mdatp`.
2. In the cluster, with a test service account that is not in kube-system, create a pod that mounts the host path `/` read-only and a second object named `i31911`. Then read secrets with that service account in ten or more test namespaces within 30 minutes, and run `kubectl get secrets -A` once as a test user.
3. In the source control organization register a self-hosted runner named `sink-test01`, and register three other runners within one hour with one test account.
4. In a test subscription create two resources named `i31911` and `i48202-test` with a test service principal.
5. From one test address fetch 40 or more script files and five source maps from the test web application within five minutes, then request `/swagger/v1/swagger.json`, `/env.js` and `/graphql` in fifteen minutes. Request `/account/forgot_password` 25 times in an hour, and `/Account/ForgotPassword` and `/Account/ResendEmailConfirmation` a few times (the run-together names must still be listed). Request a callback route such as `/oauth/callback?code=AAAA&state=notvalidb64`.
6. With a test AWS identity run `aws ec2 run-instances --dry-run` fifteen times within a minute with an invalid image, and a bounded `curl` with `--fail-with-body --connect-timeout 5 --max-time 30`. With the same identity put an object into a test bucket and delete it within a minute, and from a test address send anonymous requests for the keys `test-key-1` and `placeholder.txt` to a bucket with data events on.
7. From one test address send requests with the client strings `curl/7.88.1`, `Python-urllib/3.12` and `python-requests/2.31` for 20 or more different paths in 30 minutes, 12 requests with `Python-urllib/3.12` inside one second, and then 25 different API routes that answer 403 within five minutes. Repeat one of those client strings from a second test address 10 minutes after 10 blocked requests. Request `/uploads/artx_probe.php` and, on a test bucket with data events, anonymous `GET /zzz_nonexistent_abc.txt`; run `grep -r ETH_PRIV_KEY /srv` on a test host (the underscore strings: if a tile misses one of them, the matching list entry needs the prefix or substring form). On the same test bucket request anonymous `GET /smartx-logo.png` and `GET /contoso-redteam-docs/index.html`: neither may be rated as a placeholder key.
8. Fail sign-in with one made-up user agent for 25 or more test accounts across 20 minutes from several test addresses with no success for that user agent, then sign in successfully with that user agent as one test account that never failed. With a test service principal call Microsoft Graph with the client string `python-requests/2.31` 120 times in one hour, 25 of them refused. In a test subscription write a resource and delete it within a minute, three times, with one test principal. From one test device connect to a model endpoint host and to a search service host.

| Tile | Expect |
|---|---|
| T2-00 (Overview) | Build steps tile above zero. |
| T2-14 | Two rows: "Named secret variable encoded" (High, or High under a build agent) and "Environment dump encoded" (Medium unless the parent is a build agent). |
| T2-15 | The wallet search and the security software check, Low; Medium under a web worker or beside a T2-01, T2-12 or T2-14 finding on the same host within about a day. The `ETH_PRIV_KEY` search is listed. |
| T5-14 | The pod with the host path and the sensitive path flag (High; Critical only if its name is machine-style or the identity is on the suspect list), and the `i31911` object (Low alone). Needs the Request audit level for the host path. |
| T5-15 | The service account with the namespace count at or above the threshold, and the all-namespace list by the test user (Medium). |
| T5-16 | The `sink-test01` registration (High) and the account with three registrations in an hour (Medium). |
| T5-17 | The test service principal with two distinct resources (Low). |
| T5-18 | The test principal with three write then delete pairs (Medium). |
| FP-16 | The test address, Both patterns, Peak source maps 5 or more. |
| FP-17 | The second test address under "New address after blocked requests". |
| FP-18 | The test address with 25 requests (Medium); the `/Account/ForgotPassword` and `/Account/ResendEmailConfirmation` requests are counted. |
| FP-19 | The test address under "Several stock client strings in 30 minutes" and under "Standard library client in thread-pool bursts". |
| FP-20 | The test address with 25 refused routes in five minutes. |
| FP-12 | A "Forged sign-in callback" row for the callback request. |
| T4-22 | The made-up user agent with the number of addresses used; High with the one account that signed in without ever failing counted in Accounts That Then Succeeded. |
| T4-23 | The test service principal with the request and the refusal thresholds both passed (High). |
| T11-05 | The test identity, "DryRun or unauthorized errors in one minute". |
| T11-06 | The anonymous requests under "Anonymous request for a placeholder object key" (High) and the put then delete (Low; Medium if the key carries a probe name). A put and delete under a `_temporary/` folder is not listed. |
| T10-12 | The test device, listed for reaching a model endpoint together with a search service on one day (Medium unless a reported domain, the tooling client string or three kinds of service). |
| T5-00 (Overview) | The Kubernetes host path tile above zero. |


### Scenario E: unsigned token, marker precedence and a decoy touch (version 6.4)

Use a test web application, a test user agent and one decoy name that does not exist in production. Wait for ingestion, then set the hunt window to the last 4 hours.

1. From a test address request `/api/admin?token=eyJhbGciOiJub25lIn0.e30.`. The token header is the base64 form of `{"alg":"none"}`. Also request `/health?x=notvalidb64` on a route that is not a sign-in callback.
2. Send one request with user agent `artex-pentest/1.0`. The second-signal list contains the shorter prefix `artex-`. The specific marker must win.
3. Put `canary-vault-secret-test` into Decoy / honeytoken names. Read that secret from a test Key Vault, or sign in as a test account whose UPN is that exact value, or call a test resource whose resource ID contains that token.

| Tile | Expect |
|---|---|
| FP-12 | "Token with no signature algorithm" for the token query parameter. "Forged sign-in callback" for notvalidb64 on the non-callback route. |
| FP-09 | Match is "Tool user agent marker", not "Tool user agent, second signal only". |
| T3-17 | The test actor and source IP. Severity is Critical if the read or sign-in succeeded, and High if it was denied. An empty Decoy / honeytoken names list returns no rows. |

### Scenario F: certificate subject mismatch, detection-mode firewall match, virtual network sweep, and DNS query logs (version 6.5)

Use a test certificate authority, a test Application Gateway, a test virtual network, and a DNS diagnostic that writes DNSQueryLogs. Wait for ingestion, then set the hunt window to the last 4 hours.

1. From a test account, request a certificate whose subject names a different account, and have the authority issue it. From a second test account, cause 3 denials.
2. Send 5 requests that a detection-mode firewall rule matches, and confirm the backend returns 200. The firewall log Action is Detected or Matched, and the access log shares the transaction ID.
3. From one internal address, open allowed virtual network flows to 3 other addresses on port 445 inside 10 minutes. From a second address, produce 5 denied outbound flows in 10 minutes.
4. Resolve a test name that is on the request-capture list, or a model endpoint name, so the query is written to DNSQueryLogs.

| Tile | Expect |
|---|---|
| T3-18 | The issuing requester, Cross-Subject Events greater than 0, Severity Critical when a cross-subject request was issued. The second account is listed when Denied is 3 or more. No rows if events 4886, 4887 and 4888 are not collected. |
| FP-26 | The test source IP, Backend 2xx at least 5, Severity High. No rows if the firewall log and the access log do not share a transaction ID. |
| T2-19 | The sweep source with Signal "East-west tier-0 port sweep". The denied source with Signal "Denied outbound flow burst". |
| T6-03 or T10-01 | A row whose Evidence is "DNS query (DNSQueryLogs)" for the test query name. |

## 3. Most likely causes of a tile error on first import

| Symptom | Likely cause | Fix |
|---|---|---|
| Every tile with a suspect or allowlist reference errors the same way | The hidden parameter IocJson or FilterJson did not resolve, or its text is not being escaped as expected | Open the workbook in edit mode, show the hidden parameter block, and send the value of IocJson and the error. |
| "Failed to resolve scalar expression named ..." on an AzureDiagnostics tile | A column read directly that your workspace has never received | Tell us the column; it is wrapped in column_ifexists in the next build. |
| "Failed to resolve table or column expression named ..." | A fuzzy union that did not cover a nested reference | Tell us the tile ID. |
| Syntax error near a parameter value | A fingerprint list or threshold value with an unusual character | Send the parameter and the value. Suspect, allowlist and investigate boxes are escaped and should accept any text. |
| A tile that never finishes | Hunt window too wide for the web or process tables | Shorten the window or fill Scope to web hosts. |
| Every hunting tile is replaced by a gap notice although tables have rows | The availability parameter returned an unexpected value | Send the value of the hidden parameter Avail. |
| Overview tiles show numbers but no color state | The threshold formatter is not applied to tiles in your portal version | Cosmetic; the counts are right. |
| The drill-down shows on the Start or Hunt guide tab | The portal treats several visibility conditions as "any" instead of "all" | Cosmetic; tell us. |
