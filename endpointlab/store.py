"""SQLite evidence store and optimistic-concurrency case review journal."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import zipfile

from .detect import evaluate
from .normalize import InvalidEvent, canonical, normalize

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS workspace_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sources (
    scenario TEXT PRIMARY KEY, sha256 TEXT NOT NULL, rows_seen INTEGER NOT NULL,
    rows_inserted INTEGER NOT NULL, duplicates INTEGER NOT NULL, quarantined INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, scenario TEXT NOT NULL, line INTEGER NOT NULL,
    host TEXT NOT NULL, timestamp_ms INTEGER, event_code INTEGER NOT NULL,
    normalized TEXT NOT NULL, raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_host_time ON events(host, timestamp_ms);
CREATE INDEX IF NOT EXISTS events_scenario ON events(scenario);
CREATE TABLE IF NOT EXISTS quarantine (
    scenario TEXT NOT NULL, line INTEGER NOT NULL, reason TEXT NOT NULL,
    raw TEXT NOT NULL, PRIMARY KEY(scenario, line)
);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, scenario TEXT NOT NULL,
    severity TEXT NOT NULL, body TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS reviews (
    alert_id TEXT PRIMARY KEY REFERENCES alerts(id), version INTEGER NOT NULL,
    status TEXT NOT NULL, disposition TEXT NOT NULL, rationale TEXT NOT NULL,
    analyst TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_history (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT NOT NULL REFERENCES alerts(id),
    version INTEGER NOT NULL, body TEXT NOT NULL, UNIQUE(alert_id, version)
);
"""


class ReviewConflict(ValueError):
    pass


class EvidenceConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


def connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=15, factory=EvidenceConnection)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    return connection


def ingest_lines(connection, scenario, lines, aliases):
    counts = Counter(rows_seen=0, rows_inserted=0, duplicates=0, quarantined=0)
    for line_number, raw_line in enumerate(lines, 1):
        if not raw_line.strip():
            continue
        counts["rows_seen"] += 1
        try:
            row = json.loads(raw_line)
            event = normalize(row, scenario, line_number, aliases)
        except (ValueError, TypeError, OverflowError) as error:
            connection.execute("INSERT OR REPLACE INTO quarantine VALUES(?,?,?,?)",
                               (scenario, line_number, str(error), raw_line[:100_000]))
            counts["quarantined"] += 1
            continue
        result = connection.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?)",
                                    (event["id"], scenario, line_number, event["host"],
                                     event["timestamp_ms"], event["event_code"], canonical(event), canonical(row)))
        counts["rows_inserted" if result.rowcount else "duplicates"] += 1
    return dict(counts)


def load_events(connection):
    return [json.loads(row[0]) for row in connection.execute("SELECT normalized FROM events ORDER BY id")]


def normalization_signature(root, aliases):
    # read_text canonicalizes CRLF/LF so Windows and Linux share this contract.
    implementation = (root / "endpointlab/normalize.py").read_text(encoding="utf-8")
    return hashlib.sha256((implementation + "\n" + canonical(aliases)).encode()).hexdigest()


def build(database, root=ROOT):
    manifest = json.loads((root / "data/source-manifest.json").read_text(encoding="utf-8"))
    aliases = json.loads((root / "data/host-aliases.json").read_text(encoding="utf-8"))
    rules = json.loads((root / "rules/endpoint-rules.json").read_text(encoding="utf-8"))
    normalizer_hash = normalization_signature(root, aliases)
    # Verify every archive before making changes, including already-ingested sources.
    for source in manifest["sources"]:
        actual = hashlib.sha256((root / source["file"]).read_bytes()).hexdigest()
        if actual != source["sha256"]:
            raise ValueError(f"source hash mismatch: {source['scenario']}")
    with connect(database) as connection:
        previous = connection.execute("SELECT value FROM workspace_metadata WHERE key='normalizer_sha256'").fetchone()
        populated = connection.execute("SELECT count(*) FROM sources").fetchone()[0] > 0
        if (previous and previous[0] != normalizer_hash) or (populated and not previous):
            raise ValueError("normalization contract changed or unrecorded; use a separate database for the reviewed implementation")
        connection.execute("INSERT OR IGNORE INTO workspace_metadata VALUES('normalizer_sha256',?)", (normalizer_hash,))
        for source in manifest["sources"]:
            existing = connection.execute("SELECT sha256 FROM sources WHERE scenario=?", (source["scenario"],)).fetchone()
            if existing:
                if existing[0] != source["sha256"]:
                    raise ValueError("source revision changed; use a separate database for the reviewed snapshot")
                continue
            with zipfile.ZipFile(root / source["file"]) as archive:
                expected_members = {item["name"]: item for item in source["members"]}
                if set(archive.namelist()) != set(expected_members):
                    raise ValueError("archive members differ from reviewed manifest")
                counts = Counter()
                for member, metadata in expected_members.items():
                    raw = archive.read(member)
                    if hashlib.sha256(raw).hexdigest() != metadata["sha256"]:
                        raise ValueError("uncompressed source hash mismatch")
                    counts.update(ingest_lines(connection, source["scenario"], raw.decode("utf-8-sig").splitlines(), aliases))
                connection.execute("INSERT INTO sources VALUES(?,?,?,?,?,?)",
                                   (source["scenario"], source["sha256"], counts["rows_seen"],
                                    counts["rows_inserted"], counts["duplicates"], counts["quarantined"]))
        events = load_events(connection)
        alerts = evaluate(events, rules)
        connection.execute("UPDATE alerts SET active=0")
        for alert in alerts:
            connection.execute(
                "INSERT INTO alerts VALUES(?,?,?,?,?,1) ON CONFLICT(id) DO UPDATE SET body=excluded.body,active=1",
                (alert["id"], alert["rule_id"], alert["scenario"], alert["severity"], canonical(alert)))
        source_counts = [dict(row) for row in connection.execute("SELECT * FROM sources ORDER BY scenario")]
        warnings = Counter(warning for event in events for warning in event["warnings"])
        summary = {
            "source_rows": sum(source["rows_seen"] for source in source_counts),
            "normalized_events": len(events), "duplicate_events": sum(source["duplicates"] for source in source_counts),
            "quarantined_rows": sum(source["quarantined"] for source in source_counts),
            "unresolved_timestamps": sum(event["timestamp_ms"] is None for event in events),
            "hosts": sorted({event["host"] for event in events}),
            "time_bases": dict(sorted(Counter(event["time_basis"] for event in events).items())),
            "quality_warnings": dict(sorted(warnings.items())),
            "alerts": len(alerts), "rule_hits": dict(sorted(Counter(alert["rule_id"] for alert in alerts).items())),
            "scenario_alerts": dict(sorted(Counter(alert["scenario"] for alert in alerts).items())),
            "sources": source_counts,
            "rules_sha256": hashlib.sha256(canonical(rules).encode()).hexdigest(),
            "normalizer_sha256": normalizer_hash,
            "corpus_revision": manifest["revision"],
            "evaluation_scope": "Scenario coverage on four recorded research exercises. Event-level ground truth and production false-positive rates are unavailable.",
        }
    reports = root / "reports"
    reports.mkdir(exist_ok=True)
    for filename, value in [("summary.json", summary), ("alerts.json", alerts)]:
        (reports / filename).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    return summary


def review(connection, alert_id):
    current = connection.execute("SELECT * FROM reviews WHERE alert_id=?", (alert_id,)).fetchone()
    return dict(current) if current else {
        "alert_id": alert_id, "version": 0, "status": "open", "disposition": "unassessed",
        "rationale": "", "analyst": "", "updated_at": "",
    }


def save_review(connection, alert_id, payload):
    allowed_status = {"open", "investigating", "escalated", "closed"}
    allowed_disposition = {"unassessed", "suspicious", "benign", "false_positive"}
    if not isinstance(payload, dict) or set(payload) != {"version", "status", "disposition", "rationale", "analyst"}:
        raise ValueError("review requires version, status, disposition, rationale and analyst")
    if not isinstance(payload["version"], int) or isinstance(payload["version"], bool):
        raise ValueError("version must be an integer")
    if payload["status"] not in allowed_status or payload["disposition"] not in allowed_disposition:
        raise ValueError("invalid status or disposition")
    if not isinstance(payload["rationale"], str) or not 20 <= len(payload["rationale"].strip()) <= 4000:
        raise ValueError("write 20–4000 characters explaining the assessment and next step")
    if not isinstance(payload["analyst"], str) or not 1 <= len(payload["analyst"].strip()) <= 80:
        raise ValueError("analyst label required (1–80 characters)")
    if payload["status"] in {"closed", "escalated"} and payload["disposition"] == "unassessed":
        raise ValueError("closed or escalated cases need a disposition")
    connection.execute("BEGIN IMMEDIATE")
    try:
        if not connection.execute("SELECT 1 FROM alerts WHERE id=? AND active=1", (alert_id,)).fetchone():
            raise KeyError("active alert not found")
        current = review(connection, alert_id)
        if current["version"] != payload["version"]:
            raise ReviewConflict("case changed in another tab; reload before saving")
        transitions = {
            "open": {"open", "investigating", "escalated", "closed"},
            "investigating": {"investigating", "escalated", "closed"},
            "escalated": {"escalated", "investigating", "closed"},
            "closed": {"closed", "investigating"},
        }
        if payload["status"] not in transitions[current["status"]]:
            raise ValueError("invalid transition; reopen closed cases as investigating before escalation")
        updated = {
            "alert_id": alert_id, "version": current["version"] + 1,
            "status": payload["status"], "disposition": payload["disposition"],
            "rationale": payload["rationale"].strip(), "analyst": payload["analyst"].strip(),
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        connection.execute("INSERT INTO reviews VALUES(?,?,?,?,?,?,?) ON CONFLICT(alert_id) DO UPDATE SET version=excluded.version,status=excluded.status,disposition=excluded.disposition,rationale=excluded.rationale,analyst=excluded.analyst,updated_at=excluded.updated_at", tuple(updated.values()))
        connection.execute("INSERT INTO review_history(alert_id,version,body) VALUES(?,?,?)", (alert_id, updated["version"], canonical(updated)))
        connection.commit()
        return updated
    except Exception:
        connection.rollback()
        raise


def alert_package(connection, alert_id):
    row = connection.execute("SELECT body,active FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not row:
        raise KeyError("alert not found")
    alert = json.loads(row[0])
    evidence = []
    for event_id in alert["evidence_ids"]:
        event_row = connection.execute("SELECT normalized,raw FROM events WHERE id=?", (event_id,)).fetchone()
        evidence.append({"event": json.loads(event_row[0]), "raw": json.loads(event_row[1])})
    history = [json.loads(item[0]) for item in connection.execute("SELECT body FROM review_history WHERE alert_id=? ORDER BY version", (alert_id,))]
    return {"alert": alert, "active": bool(row[1]), "evidence": evidence, "review": review(connection, alert_id), "history": history,
            "disclosure": "Local portfolio investigation of recorded lab activity. Analyst dispositions are demonstration assessments, not corpus ground-truth labels."}
