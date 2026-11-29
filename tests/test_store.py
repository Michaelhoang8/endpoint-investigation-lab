from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from endpointlab.detect import evaluate
from endpointlab.normalize import canonical
from endpointlab.server import create_server
from endpointlab.store import ROOT, ReviewConflict, alert_package, build, connect, ingest_lines, review, save_review
from test_detection import FIXTURES, RULES, fixture_events, raw_event


class CaseStoreTests(unittest.TestCase):
    def setUp(self):
        runtime = ROOT / "runtime"
        runtime.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="case-tests-", dir=runtime)
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "evidence.sqlite"
        self.assertTrue(self.path.resolve().is_relative_to(runtime.resolve()))
        self.events = fixture_events(FIXTURES["cases"][0])
        self.alert = evaluate(self.events, [RULES[0]])[0]
        with connect(self.path) as connection:
            event = self.events[0]
            connection.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)", (event["id"], event["scenario"], event["line"], event["host"], event["timestamp_ms"], event["event_code"], canonical(event), canonical(raw_event())))
            connection.execute("INSERT INTO alerts VALUES(?,?,?,?,?,1)", (self.alert["id"], self.alert["rule_id"], self.alert["scenario"], self.alert["severity"], canonical(self.alert)))
        self.payload = {"version": 0, "status": "investigating", "disposition": "suspicious", "rationale": "Fixture assessment: verify task owner and approved change record before escalation.", "analyst": "Fixture analyst"}

    def test_review_persists_with_exact_evidence_and_history(self):
        with connect(self.path) as connection:
            save_review(connection, self.alert["id"], self.payload)
        with connect(self.path) as connection:
            package = alert_package(connection, self.alert["id"])
            self.assertEqual(package["review"]["version"], 1)
            self.assertEqual(package["history"][0]["rationale"], self.payload["rationale"])
            self.assertEqual(package["evidence"][0]["event"]["id"], self.alert["evidence_ids"][0])

    def test_stale_case_revision_cannot_overwrite(self):
        with connect(self.path) as connection:
            save_review(connection, self.alert["id"], self.payload)
            with self.assertRaises(ReviewConflict):
                save_review(connection, self.alert["id"], self.payload)
            self.assertEqual(len(alert_package(connection, self.alert["id"])["history"]), 1)

    def test_concurrent_case_edits_have_one_winner(self):
        def change():
            with connect(self.path) as connection:
                try:
                    save_review(connection, self.alert["id"], self.payload)
                    return "saved"
                except ReviewConflict:
                    return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: change(), range(2)))
        self.assertCountEqual(results, ["saved", "conflict"])

    def test_unknown_alert_does_not_create_orphan_notes(self):
        with connect(self.path) as connection:
            with self.assertRaises(KeyError):
                save_review(connection, "missing", self.payload)
            self.assertEqual(connection.execute("SELECT count(*) FROM review_history").fetchone()[0], 0)

    def test_closed_case_requires_reopening_before_escalation(self):
        with connect(self.path) as connection:
            save_review(connection, self.alert["id"], {**self.payload, "status": "closed"})
            with self.assertRaises(ValueError):
                save_review(connection, self.alert["id"], {**self.payload, "version": 1, "status": "escalated"})
            reopened = save_review(connection, self.alert["id"], {**self.payload, "version": 1})
            self.assertEqual(reopened["version"], 2)

    def test_closure_needs_disposition_and_substantive_rationale(self):
        with connect(self.path) as connection:
            for patch in [{"rationale": "ok"}, {"status": "closed", "disposition": "unassessed"}, {"version": True}]:
                with self.subTest(patch=patch), self.assertRaises(ValueError):
                    save_review(connection, self.alert["id"], {**self.payload, **patch})

    def test_ingestion_quarantines_malformed_and_missing_host(self):
        with connect(self.path) as connection:
            counts = ingest_lines(connection, "invalid-fixture", ['not json', '{"EventID": 1}', '[]', json.dumps(raw_event())], {})
            self.assertEqual(counts["quarantined"], 3)
            self.assertEqual(counts["rows_inserted"], 1)

    def test_duplicate_replay_does_not_add_events(self):
        with connect(self.path) as connection:
            source = json.dumps(raw_event())
            counts = ingest_lines(connection, "duplicate-fixture", [source, source], {})
            self.assertEqual(counts["rows_inserted"], 1)
            self.assertEqual(counts["duplicates"], 1)

    def test_http_errors_and_cross_origin_protection(self):
        server = create_server(self.path, 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        def request(path, data=None, headers=None):
            body = json.dumps(data).encode() if data is not None else None
            req = Request(base + path, body, headers={"Content-Type": "application/json", **(headers or {})})
            try:
                with urlopen(req) as response:
                    return response.status, json.load(response)
            except HTTPError as error:
                return error.code, json.load(error)
        try:
            self.assertEqual(request("/api/alerts/missing")[0], 404)
            self.assertEqual(request("/api/reviews/missing", self.payload)[0], 404)
            self.assertEqual(request("/api/reviews/" + self.alert["id"], self.payload, {"Origin": "https://untrusted.example"})[0], 403)
            self.assertEqual(request("/api/reviews/" + self.alert["id"], self.payload)[0], 200)
            self.assertEqual(request("/api/reviews/" + self.alert["id"], self.payload)[0], 409)
            self.assertEqual(request("/api/alerts", headers={"Host": "evil.example"})[0], 403)
            self.assertEqual(request("/api/events?q=%27%20OR%201%3D1--")[1]["total"], 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


class RealCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = ROOT / "runtime/test-corpus.sqlite"
        cls.summary = build(cls.path)

    def test_source_rows_reconcile(self):
        summary = self.summary
        self.assertEqual(summary["source_rows"], 72836)
        self.assertEqual(summary["normalized_events"] + summary["duplicate_events"] + summary["quarantined_rows"], summary["source_rows"])
        self.assertEqual(summary["unresolved_timestamps"], 23)

    def test_expected_scenario_coverage_and_known_gap(self):
        self.assertEqual(self.summary["rule_hits"], {"EP-101": 2, "EP-102": 1, "EP-103": 3, "EP-201": 2, "EP-202": 1})
        self.assertNotIn("EP-104", self.summary["rule_hits"])
        self.assertEqual(len(self.summary["scenario_alerts"]), 4)

    def test_every_alert_has_retained_matching_source_records(self):
        with connect(self.path) as connection:
            for row in connection.execute("SELECT id FROM alerts WHERE active=1"):
                package = alert_package(connection, row[0])
                self.assertEqual(len(package["evidence"]), len(package["alert"]["evidence_ids"]))
                self.assertTrue(all(item["raw"]["EventID"] == item["event"]["event_code"] for item in package["evidence"]))

    def test_rebuild_is_idempotent_and_deterministic(self):
        before = {file: (ROOT / "reports" / file).read_bytes() for file in ["summary.json", "alerts.json"]}
        self.assertEqual(build(self.path), self.summary)
        self.assertTrue(all((ROOT / "reports" / file).read_bytes() == contents for file, contents in before.items()))

    def test_normalization_contract_change_requires_new_workspace(self):
        with patch("endpointlab.store.normalization_signature", return_value="changed-contract"):
            with self.assertRaisesRegex(ValueError, "normalization contract changed"):
                build(self.path)
        with connect(self.path) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM events").fetchone()[0], 72816)


if __name__ == "__main__":
    unittest.main()
