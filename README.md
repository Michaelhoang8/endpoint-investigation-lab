# Endpoint investigation lab

Replay captured Windows telemetry, inspect the records behind each alert, and leave a versioned case assessment another analyst can follow.

![Correlated endpoint investigation](docs/screenshots/investigation.png)

**72,836 source rows · 72,816 unique events · 6 rules · 9 evidence-backed alerts**

This is an independent portfolio project based on a real [AlphaSense Security Operations Analyst II posting](https://job-boards.greenhouse.io/alphasense/jobs/8693315002). The source is actual telemetry recorded by Open Threat Research Forge during controlled research exercises. No attacks were executed to create this project, and the data is not from an employer or production incident.

## Review the work

- [Recorded investigation walkthrough](docs/recordings/walkthrough.mp4) and [eight screenshots](docs/SCREENSHOTS.md).
- [Replay results](reports/summary.json), [exact alert evidence](reports/alerts.json) and [separate corpus/fixture evaluation](reports/evaluation.json).
- [Example case export](reports/example-case-export.json), containing the source records and two demonstration review revisions.
- [Architecture and design decisions](docs/ARCHITECTURE.md), [triage runbook](docs/RUNBOOK.md) and [interview walkthrough](docs/INTERVIEW.md).
- [Dataset provenance and licence](docs/DATA-SOURCES.md), including pinned download URLs and archive/member hashes.

## Run locally

Requires Python 3.12 or newer. Runtime and replay use the standard library; no database service, API key or network connection is required.

```sh
python -m endpointlab build
python -m endpointlab serve
```

Open **http://127.0.0.1:8782**. The server binds to loopback. SQLite evidence and case notes are stored in the ignored `runtime/evidence.sqlite` file. Use `--database path/to/another.sqlite` on both commands for a separate investigation workspace. Building again verifies source hashes, skips already-ingested archives and recomputes the active rule results without discarding review history.

## What is implemented

| Investigation need | Working implementation |
|---|---|
| Trust the input | Archive/member SHA-256 checks, schema validation, malformed-row quarantine, source-line references and exact-record deduplication |
| Understand time | Explicit clock basis; unresolved local timestamps excluded from correlation; capture/Sysmon disagreement visible |
| Explain a signal | Versioned declarative predicates, Windows access-mask checks, bounded grouping and exact contributing event IDs |
| Connect activity | Cross-host task-registration and account-creation sequences using explicit lab aliases, entity keys and a 30-second window |
| Investigate beyond alerts | Literal event search, endpoint filters and retained normalized/source fields |
| Hand a case to someone else | Structured disposition/rationale, durable revision journal, two-tab conflict protection and JSON export |
| Review rule quality | Authored positive/negative regressions, corpus observations, explicit coverage gaps and expiring exact-host suppression support in the engine |

The rule format is a small project-specific JSON contract, **not a Sigma implementation**. Suppression logic is tested as an engine feature; the shipped corpus replay applies no suppressions. There is no automated containment, EDR integration, cloud deployment or live endpoint collection.

## What the data actually showed

The four archives contain **20 exact duplicate rows** and **23 events without a timezone-resolved timestamp**. Another **26,889 events** have a capture/Sysmon timestamp difference greater than five seconds. That difference is not a measured ingestion delay; it can include delivery, clock and source-serialization effects.

Five rules produce observed alerts. The encoded-PowerShell rule has no matching process-start event in these captures, despite encoded text appearing elsewhere in parent-process context. That distinction is kept visible rather than promoting a parent command into missing evidence. The [evaluation report](reports/evaluation.json) records 12 authored fixture checks separately. Neither those fixtures nor four chosen research exercises establish production precision, recall or false-positive rates.

![Cross-host task evidence](docs/screenshots/task-correlation.png)

## Verify

```sh
python -m unittest discover -s tests -v
python scripts/evaluate_corpus.py
```

The **36 tests** cover source reconciliation, malformed records, deduplication, changed-normalizer rejection, rule boundaries, clock/host/scenario isolation, missing keys, access-mask semantics, replay order, strictly earlier sequence timestamps, suppression expiry, evidence retention, concurrent reviews, invalid transitions, HTTP errors and deterministic rebuilds.

Browser checks require the optional development dependency:

```sh
python -m pip install -r requirements-dev.txt
python -m playwright install chromium
python scripts/capture_evidence.py --browser chromium --no-record
```

Omit `--no-record` to regenerate screenshots and video; that also requires `ffmpeg`. The default local browser is Microsoft Edge. [Browser evidence](tests/browser-validation.json) records 15 checks and screenshot hashes. Export validation checks the exact browser-generated Blob and download event; native download-to-filesystem transfer was not verified. The [CI workflow](.github/workflows/validate.yml) runs unit/integration tests, deterministic replay, fixture evaluation and real Chromium interactions on Ubuntu 24.04.

## Job relationship

The employer posting was available with its application form on **29 November 2026**. It is a Canada-remote role requiring Pacific-hours availability; Alberta is among the listed eligible provinces. The role asks for **2–4+ years of relevant experience**, so this is a stretch-role learning project, not a substitute for that experience. [Dated job record](docs/job-source.json).

| Relevant responsibility | Repository evidence |
|---|---|
| Endpoint alert triage and investigation | Queue, contributing-event timeline and source inspection |
| Correlate logs and establish scope | Two cross-host rules with explicit entity/time constraints |
| Write defensible case notes and handoffs | Assessment form, revision journal, export and runbook |
| Improve detection quality | Versioned rules, regression fixtures and honest coverage gaps |

The project covers endpoint investigation. It does not claim experience with the employer's cloud, identity, SIEM or EDR systems. Built with AI assistance; source, tests and captured evidence are included so the work can be inspected and explained.

Original code: [MIT](LICENSE). Captured data: retained [OTRF licence](data/OTRF-LICENSE.txt) and [licence discrepancy note](docs/DATA-SOURCES.md#licence-record).
