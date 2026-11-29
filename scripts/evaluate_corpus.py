"""Report scenario observations separately from authored rule-regression results."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from endpointlab.detect import evaluate
from endpointlab.normalize import normalize
from endpointlab.store import ROOT

rules = json.loads((ROOT / "rules/endpoint-rules.json").read_text(encoding="utf-8"))
fixtures = json.loads((ROOT / "tests/fixtures/rule-cases.json").read_text(encoding="utf-8"))
summary = json.loads((ROOT / "reports/summary.json").read_text(encoding="utf-8"))
results = []
for case in fixtures["cases"]:
    events = []
    for index, fields in enumerate(case["events"], 1):
        row = {"EventID": 1, "Hostname": "lab1.example", "SourceName": "Microsoft-Windows-Sysmon",
               "@timestamp": "2026-01-01T00:00:00Z", "ProcessGuid": "{fixture-process}", **fields}
        events.append(normalize(row, "fixture", index, {"lab2": "lab2.example"}))
    observed = len(evaluate(events, [rule for rule in rules if rule["id"] == case["rule"]]))
    results.append({"case": case["name"], "rule_id": case["rule"], "expected_alerts": case["expected"], "observed_alerts": observed, "pass": observed == case["expected"]})
if not all(result["pass"] for result in results):
    raise SystemExit("fixture regression failure")
report = {
    "fixture_version": fixtures["version"], "fixture_disclosure": fixtures["disclosure"],
    "fixture_results": results,
    "corpus_observations": [{"rule_id": rule["id"], "alerts": summary["rule_hits"].get(rule["id"], 0), "observed_in_corpus": rule["id"] in summary["rule_hits"]} for rule in rules],
    "scenario_alert_counts": summary["scenario_alerts"],
    "not_measured": ["Production precision", "Production recall", "False-positive rate", "Coverage of every behavior in a capture"],
    "interpretation": "All four selected exercises produce at least one alert. Five rules have captured-event evidence. EP-104 only has authored fixture coverage; parent command lines do not substitute for a missing process-start event.",
}
(ROOT / "reports/evaluation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"fixture_checks_passed": len(results), "corpus_rules_exercised": sum(item["observed_in_corpus"] for item in report["corpus_observations"])}))
