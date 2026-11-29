# Explaining the project conversationally

## Thirty seconds

“I built a small endpoint-investigation system around the responsibilities in a Canadian security-operations posting. I used public Windows logs captured by a security research group, normalized them into SQLite, and wrote rules that retain the exact events behind each alert. The useful part is the investigation workflow: I can connect activity across two hosts, check the original records and save a case assessment with a history of changes.”

Use this after reviewing the code and evidence yourself. It is an AI-assisted independent portfolio project, not professional SOC employment or work for AlphaSense.

## Where did the data come from?

“Open Threat Research Forge published ZIP files containing JSON-line logs from controlled lab exercises. I downloaded four exact files at a pinned repository commit. I didn't scrape an employer, generate the source events or run the recorded attack commands. The repo contains the original archives and checksums, so someone can rebuild the same results offline.”

## What did you find?

“The archives have 72,836 rows. Twenty are exact duplicates, leaving 72,816 unique events. Twenty-three events have a local timestamp without a reliable timezone, so I retain them for investigation but exclude them from correlation. There are also substantial differences between capture timestamps and Sysmon UTC fields. I show the chosen time basis rather than pretending the timestamps all mean the same thing.”

The word “unique” means exact canonical JSON records within a scenario, not unique users, endpoints or incidents.

## Explain one detection

“One capture has a WMI request on one workstation that names a new account on a second workstation. A Windows Security event 4720 then records that account's creation on the target. The correlation checks the target identity, account name, source exercise, clock basis and a 30-second window. The alert contains both source-event IDs. It gives the analyst a useful timeline; it doesn't prove the activity was unauthorized.”

Show [the investigation screenshot](screenshots/investigation.png) and the contributing records in [alerts.json](../reports/alerts.json).

## What was a difficult implementation decision?

“Time ordering. Initially it's tempting to sort events by time and a unique ID and call that a sequence. But when both events have the same millisecond, the ID only gives an arbitrary order. I made sequences require a strictly earlier start and added tests that reverse the IDs and input order. I also use integer millisecond truncation so a displayed boundary matches what the engine compares.”

## How did you test it?

“There are 36 automated tests for normalization, rule boundaries, source reconciliation, replay, API behavior and case persistence. Six rules have positive and negative authored examples. Then I run the rules on the actual captured corpus. Five produce observed alerts; the PowerShell encoded-command rule only has fixture coverage because this corpus lacks its matching process-start event. Browser checks cover inspecting evidence, saving and reloading notes, conflicting edits and malicious-looking text rendered safely.”

## How do you measure accuracy?

“I don't claim a production accuracy score. The selected research captures don't provide complete event-level malicious/benign labels or a representative enterprise background distribution. I report which scenarios and rules have observed evidence, and I keep authored regression results separate. To measure operational false positives, I'd need reviewed representative traffic, an adjudication process and a documented sampling period.”

## How do two analysts avoid losing notes?

“Every save includes the case version the tab loaded. SQLite checks and updates it in one transaction, and appends an audit entry. In the two-tab test, the first update succeeds; the second gets a conflict and keeps its draft. The analyst reloads and reconciles rather than silently replacing someone else's assessment.”

## What would you add for production?

“Authentication and authorization, protected audit storage, a retention policy, source-specific clock contracts, tested ingestion at the expected volume and representative rule evaluation. I'd also broaden coverage beyond these older Windows captures to current cloud and identity telemetry. This local project does not stand in for experience administering a commercial SIEM or responding to real incidents.”

## Defensible résumé wording

Built an endpoint-investigation portfolio using 72,836 publicly captured Windows log rows. Implemented normalization, versioned detection rules, cross-host event correlation, source-evidence tracing and revision-controlled case assessments; validated replay boundaries, concurrent edits and browser workflows with automated tests.

Do not claim a production deployment, employer affiliation, real incident response, customer adoption or measured reductions in false positives.
