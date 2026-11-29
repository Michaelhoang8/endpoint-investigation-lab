# Architecture and decisions

```mermaid
flowchart LR
  A[Pinned JSON log archives] --> B[Hash validation and normalization]
  B --> C[(SQLite evidence)]
  B --> Q[Malformed row quarantine]
  C --> D[Versioned event and sequence rules]
  D --> E[Alerts with contributing IDs]
  E --> F[Loopback investigation interface]
  F --> G[(Case revisions and journal)]
  C --> F
```

## Evidence boundary

The source archives are immutable inputs. Before any build changes the database, every archive hash is compared with the manifest. Each member is separately verified. Ingestion records source hashes and counts; replaying an existing hash does not insert another copy. The workspace also stores a signature of the normalization implementation and explicit host aliases. A changed archive, normalization implementation or alias contract requires a new reviewed database, preventing a new replay from silently reusing stale normalized rows. Malformed JSON, missing endpoint/provider and invalid event codes enter a quarantine table instead of the evidence table.

SQLite stores normalized fields and complete original event JSON. Indexes support endpoint/time and scenario pivots. Arbitrary SQL is not exposed over HTTP. Text searches escape LIKE wildcard characters and use bound parameters. Searches return a bounded first 100 results (maximum 200 through the API), with the total count stated explicitly.

## Clock contract

Normalization chooses an offset-bearing `@timestamp` first, explicit Sysmon `UtcTime` second, then offset-bearing `TimeCreated`. The first is called `capture_utc`, not assumed to be the exact host event time. Naive local timestamps are preserved in raw evidence but stay unresolved for correlation. Twenty-three unique rows have this limitation.

The engine compares capture and Sysmon fields where both exist and flags differences over five seconds. The 26,889 differences may include arrival delay, clock and timestamp interpretation effects; the project does not label them ingestion latency. Correlations never mix clock bases. They establish ordering on the chosen recorded clock, not physical causality.

Milliseconds use exact integer truncation, matching displayed ISO timestamps. A sequence requires `start < end <= start + window`. Equal-millisecond events cannot establish an order from their hashes. Batch replay sorts by recorded time; ingestion order is irrelevant. This is an offline batch contract, not an unbounded live-stream watermark system.

## Rule contract

`rules/endpoint-rules.json` defines a deliberately small JSON language: `all`/`any` predicates; exact, contains, suffix, regular-expression and bit-mask comparisons; event groups and two-stage sequences. Unknown fields/operators fail validation. It is not Sigma-compatible.

Every group isolates scenario and clock basis. Process rules also isolate endpoint and process GUID. Sequence groups require the resolved target endpoint plus task/account identity. Missing group fields do not collapse into one unknown bucket. Host aliases are explicit in `data/host-aliases.json`; stripping a domain from an arbitrary host is not an identity resolver.

Event rules bundle matching events into non-overlapping windows anchored at the first match. Sequence rules pair a confirmation with the nearest strictly earlier matching request in the same group, within 30 seconds. A sequence match strengthens an investigation but does not prove authorization or malicious intent.

An alert ID hashes its rule ID/version, the complete rule fingerprint and ordered evidence IDs. A rule-content change creates a new identity even if its author forgets to change the display version. Old alert rows become inactive, preserving their case history. Reviewers should still increment rule versions for intentional revisions.

The engine supports exact-host, rule-specific suppressions with a reason and expiry checked against an explicit `as_of` time. Wildcard hosts are rejected and suppressed alerts retain evidence and rationale. No suppressions are applied to the delivered replay; the feature is covered by authored tests, not claimed as an operated enterprise allowlist.

## Case persistence

Each saved review supplies the version the analyst loaded. `BEGIN IMMEDIATE` serializes the read/check/write: one of two simultaneous edits succeeds, and the other receives HTTP409. Every success appends a durable journal entry. Source records never change because an analyst marks a case benign or suspicious.

Closure and escalation require a disposition and 20–4000 characters of rationale. Closed cases must reopen as investigating before escalation. Unknown or inactive alert IDs cannot receive new notes. Exports include the current assessment, every saved revision, exact contributing records and the demonstration-data disclosure.

## Local service boundary

The server binds to loopback, validates Host, rejects foreign Origin values for writes, requires JSON bodies, caps write size and returns a restrictive content security policy. The frontend renders telemetry and notes with text nodes, including raw-event JSON. There are no arbitrary uploads, shell calls, remote containment actions or user-supplied regex rules exposed by the API.

This is a single-user local tool. It does not implement authenticated analysts, tamper-evident signed audit storage, a multi-tenant service, role-based access control or external SIEM/EDR integrations. A local user with filesystem access can modify SQLite files. Production deployment would need those controls, source-specific parsers, broader representative evaluation and a defined retention policy.

## Main API

| Method and path | Behavior |
|---|---|
| `GET /api/summary` | Deterministic corpus and rule counts |
| `GET /api/alerts` | Active detections with current review state |
| `GET /api/alerts/{id}` | Exact source evidence, review and journal |
| `POST /api/reviews/{id}` | Validated, version-checked case update |
| `GET /api/events?host=&scenario=&q=&limit=` | Parameterized literal search |
| `GET /api/rules` | Inspected rule definitions |
| `GET /api/quality` | Source manifest and quarantine overview |
