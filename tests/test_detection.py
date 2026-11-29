from copy import deepcopy
import json
from pathlib import Path
import unittest

from endpointlab.detect import evaluate, matches, validate_rules
from endpointlab.normalize import InvalidEvent, normalize

ROOT = Path(__file__).resolve().parents[1]
RULES = json.loads((ROOT / "rules/endpoint-rules.json").read_text())
FIXTURES = json.loads((ROOT / "tests/fixtures/rule-cases.json").read_text())


def raw_event(**overrides):
    return {"EventID": 1, "Hostname": "lab1.example", "SourceName": "Microsoft-Windows-Sysmon",
            "@timestamp": "2026-01-01T00:00:00Z", "ProcessGuid": "{fixture-process}", **overrides}


def fixture_events(case):
    return [normalize(raw_event(**row), "fixture", index, {"lab2": "lab2.example"})
            for index, row in enumerate(case["events"], 1)]


class NormalizationTests(unittest.TestCase):
    def test_identity_is_stable_across_json_order_and_line(self):
        row = raw_event()
        self.assertEqual(normalize(row, "s", 1)["id"], normalize(dict(reversed(list(row.items()))), "s", 99)["id"])

    def test_scenarios_are_distinct_evidence_domains(self):
        self.assertNotEqual(normalize(raw_event(), "a", 1)["id"], normalize(raw_event(), "b", 1)["id"])

    def test_naive_local_time_is_retained_but_not_correlatable(self):
        row = raw_event(TimeCreated="2026-01-01 00:00:00")
        del row["@timestamp"]
        event = normalize(row, "s", 1)
        self.assertIsNone(event["timestamp_ms"])
        self.assertEqual(event["time_basis"], "unresolved")

    def test_explicit_utc_field_can_use_naive_serialization(self):
        row = raw_event(UtcTime="2026-01-01 00:00:00")
        del row["@timestamp"]
        self.assertEqual(normalize(row, "s", 1)["recorded_at"], "2026-01-01T00:00:00.000Z")

    def test_submillisecond_precision_matches_displayed_time(self):
        event = normalize(raw_event(**{"@timestamp": "2026-01-01T00:00:00.999900Z"}), "s", 1)
        self.assertTrue(event["recorded_at"].endswith("00.999Z"))
        self.assertEqual(event["timestamp_ms"] % 1000, 999)

    def test_timezone_offset_and_clock_disagreement(self):
        event = normalize(raw_event(**{"@timestamp": "2026-01-01T01:00:00+01:00", "UtcTime": "2026-01-01 05:00:00"}), "s", 1)
        self.assertEqual(event["recorded_at"], "2026-01-01T00:00:00.000Z")
        self.assertIn("capture_sysmon_difference_over_5s", event["warnings"])

    def test_endpoint_required_collector_host_not_substitute(self):
        row = raw_event(host="collector.example")
        del row["Hostname"]
        with self.assertRaises(InvalidEvent):
            normalize(row, "s", 1)

    def test_invalid_event_codes_rejected(self):
        for value in [True, 1.5, "1.0", -1, None]:
            with self.subTest(value=value), self.assertRaises(InvalidEvent):
                normalize(raw_event(EventID=value), "s", 1)

    def test_remote_host_requires_explicit_alias(self):
        event = normalize(raw_event(CommandLine="schtasks /create /s UNKNOWN /tn x"), "s", 1)
        self.assertEqual(event["target_host"], "")
        self.assertIn("unresolved_remote_host", event["warnings"])


class DetectionTests(unittest.TestCase):
    def test_versioned_positive_and_negative_fixtures(self):
        for case in FIXTURES["cases"]:
            with self.subTest(case=case["name"]):
                rules = [rule for rule in RULES if rule["id"] == case["rule"]]
                self.assertEqual(len(evaluate(fixture_events(case), rules)), case["expected"])

    def test_reversed_ingestion_order_does_not_change_replay(self):
        events = fixture_events(FIXTURES["cases"][8])
        self.assertEqual(evaluate(events, RULES), evaluate(list(reversed(events)), RULES))

    def test_sequence_window_inclusive_boundary_and_outside(self):
        case = deepcopy(FIXTURES["cases"][8])
        case["events"][1]["@timestamp"] = "2026-01-01T00:00:30Z"
        rule = [RULES[4]]
        self.assertEqual(len(evaluate(fixture_events(case), rule)), 1)
        case["events"][1]["@timestamp"] = "2026-01-01T00:00:30.001Z"
        self.assertEqual(evaluate(fixture_events(case), rule), [])

    def test_confirmation_before_request_not_correlated(self):
        case = deepcopy(FIXTURES["cases"][8])
        case["events"][1]["@timestamp"] = "2025-12-31T23:59:59Z"
        self.assertEqual(evaluate(fixture_events(case), [RULES[4]]), [])

    def test_equal_timestamps_never_use_hash_order_as_causality(self):
        case = deepcopy(FIXTURES["cases"][8])
        case["events"][1]["@timestamp"] = "2026-01-01T00:00:00Z"
        events = fixture_events(case)
        for identifiers in [("000", "999"), ("999", "000")]:
            events[0]["id"], events[1]["id"] = identifiers
            self.assertEqual(evaluate(events, [RULES[4]]), [])
            self.assertEqual(evaluate(list(reversed(events)), [RULES[4]]), [])

    def test_cross_host_scenario_and_clock_isolation(self):
        for field, value in [("target_host", "other.example"), ("scenario", "other"), ("time_basis", "sysmon_utc")]:
            events = fixture_events(FIXTURES["cases"][8])
            events[1][field] = value
            with self.subTest(field=field):
                self.assertEqual(evaluate(events, [RULES[4]]), [])

    def test_unknown_time_cannot_join(self):
        events = fixture_events(FIXTURES["cases"][8])
        events[0]["timestamp_ms"] = None
        self.assertEqual(evaluate(events, [RULES[4]]), [])

    def test_missing_group_key_does_not_merge_unknown_processes(self):
        event = fixture_events(FIXTURES["cases"][0])[0]
        event["process_guid"] = ""
        self.assertEqual(evaluate([event], [RULES[0]]), [])

    def test_rule_version_or_logic_change_changes_alert_identity(self):
        events = fixture_events(FIXTURES["cases"][0])
        original = evaluate(events, [RULES[0]])[0]["id"]
        changed = deepcopy(RULES[0])
        changed["version"] += 1
        self.assertNotEqual(original, evaluate(events, [changed])[0]["id"])
        changed = deepcopy(RULES[0])
        changed["window_seconds"] = 20
        self.assertNotEqual(original, evaluate(events, [changed])[0]["id"])

    def test_duplicate_input_does_not_duplicate_evidence_ids(self):
        events = fixture_events(FIXTURES["cases"][0])
        alerts = evaluate(events + events, [RULES[0]])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(alerts[0]["evidence_ids"]), 1)

    def test_access_mask_uses_bits_not_string_equality(self):
        predicate = {"field": "granted_access", "op": "bit_any", "value": "0x10"}
        self.assertTrue(matches({"granted_access": "2097151"}, predicate))
        self.assertFalse(matches({"granted_access": "garbage"}, predicate))

    def test_unrecognized_rule_fields_fail_closed(self):
        rule = deepcopy(RULES[0])
        rule["where"] = {"field": "imaginary", "op": "eq", "value": "x"}
        with self.assertRaises(ValueError):
            validate_rules([rule])

    def test_suppression_is_exact_expiring_and_auditable(self):
        events = fixture_events(FIXTURES["cases"][0])
        suppression = {"id": "fixture-suppression", "rule_id": "EP-101", "host": "lab1.example", "reason": "Reviewed fixture only", "expires_at": "2026-02-01T00:00:00Z"}
        alert = evaluate(events, [RULES[0]], [suppression], "2026-01-01T00:00:00Z")[0]
        self.assertTrue(alert["suppressed"])
        self.assertEqual(alert["suppression"]["reason"], "Reviewed fixture only")
        self.assertFalse(evaluate(events, [RULES[0]], [suppression], "2026-02-01T00:00:00Z")[0]["suppressed"])
        suppression["host"] = "*.example"
        with self.assertRaises(ValueError):
            evaluate(events, [RULES[0]], [suppression], "2026-01-01T00:00:00Z")


if __name__ == "__main__":
    unittest.main()
