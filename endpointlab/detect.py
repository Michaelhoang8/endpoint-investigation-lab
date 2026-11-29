"""Versioned declarative rules with bounded, explainable event-time grouping."""
from collections import defaultdict
import hashlib
import json
import re

from .normalize import canonical, parse_time

FIELDS = {
    "scenario", "host", "provider", "event_code", "time_basis", "image", "parent_image",
    "command_line", "process_guid", "parent_guid", "target_image", "target_host", "task_name",
    "account_name", "user", "granted_access", "channel", "record_number",
}
OPERATORS = {"eq", "contains", "endswith", "regex", "bit_any"}


def validate_predicate(predicate):
    if not isinstance(predicate, dict):
        raise ValueError("predicate must be an object")
    if set(predicate) in ({"all"}, {"any"}):
        items = next(iter(predicate.values()))
        if not isinstance(items, list) or not items:
            raise ValueError("predicate group cannot be empty")
        for item in items:
            validate_predicate(item)
        return
    if set(predicate) != {"field", "op", "value"}:
        raise ValueError("predicate needs field, op and value")
    if predicate["field"] not in FIELDS or predicate["op"] not in OPERATORS:
        raise ValueError("unknown rule field or operator")
    if predicate["op"] == "regex":
        re.compile(predicate["value"], re.I)
    if predicate["op"] == "bit_any":
        int(str(predicate["value"]), 0)


def validate_rules(rules):
    seen = set()
    for rule in rules:
        if rule["id"] in seen or not isinstance(rule.get("version"), int) or rule["version"] < 1:
            raise ValueError("duplicate rule id or invalid version")
        seen.add(rule["id"])
        if rule["kind"] not in {"event", "sequence"}:
            raise ValueError("unsupported rule kind")
        if not 1 <= rule.get("window_seconds", 1) <= 3600:
            raise ValueError("rule window outside 1–3600 seconds")
        groups = rule.get("group_by", [])
        if not groups or not set(groups) <= FIELDS or "scenario" not in groups or "time_basis" not in groups:
            raise ValueError("grouping must isolate scenario and clock basis")
        if rule["kind"] == "sequence":
            validate_predicate(rule["first"])
            validate_predicate(rule["then"])
        else:
            validate_predicate(rule["where"])


def matches(event, predicate):
    if "all" in predicate:
        return all(matches(event, part) for part in predicate["all"])
    if "any" in predicate:
        return any(matches(event, part) for part in predicate["any"])
    value = event.get(predicate["field"])
    if value is None or value == "":
        return False
    expected = predicate["value"]
    op = predicate["op"]
    if op == "eq":
        return str(value).casefold() == str(expected).casefold()
    if op == "contains":
        return str(expected).casefold() in str(value).casefold()
    if op == "endswith":
        return str(value).casefold().endswith(str(expected).casefold())
    if op == "regex":
        return re.search(expected, str(value), re.I) is not None
    if op == "bit_any":
        try:
            return bool(int(str(value), 0) & int(str(expected), 0))
        except ValueError:
            return False
    raise ValueError("unknown predicate operator")


def group_key(event, rule):
    values = tuple(event.get(field, "") for field in rule["group_by"])
    return values if all(value != "" and value is not None for value in values) else None


def make_alert(rule, events):
    ordered = sorted({event["id"]: event for event in events}.values(), key=lambda item: (item["timestamp_ms"], item["id"]))
    fingerprint = hashlib.sha256(canonical(rule).encode()).hexdigest()
    identity = [rule["id"], rule["version"], fingerprint, [event["id"] for event in ordered]]
    return {
        "id": hashlib.sha256(canonical(identity).encode()).hexdigest()[:24],
        "rule_id": rule["id"], "rule_version": rule["version"], "rule_sha256": fingerprint,
        "title": rule["title"], "severity": rule["severity"], "techniques": rule["techniques"],
        "scenario": ordered[0]["scenario"], "host": ordered[-1]["host"],
        "hosts": sorted({event["host"] for event in ordered}),
        "start": ordered[0]["recorded_at"], "end": ordered[-1]["recorded_at"],
        "time_basis": ordered[0]["time_basis"],
        "evidence_ids": [event["id"] for event in ordered],
        "explanation": rule["explanation"], "suppressed": False, "suppression": None,
    }


def evaluate(events, rules, suppressions=(), as_of=None):
    validate_rules(rules)
    # The replay contract is event-time batch order, not ingestion order.
    ordered = sorted((event for event in events if event["timestamp_ms"] is not None),
                     key=lambda item: (item["timestamp_ms"], item["id"]))
    alerts = []
    for rule in rules:
        buckets = defaultdict(list)
        for event in ordered:
            key = group_key(event, rule)
            if key is not None:
                buckets[key].append(event)
        window = rule["window_seconds"] * 1000
        for bucket in buckets.values():
            if rule["kind"] == "event":
                pending = []
                for event in bucket:
                    if not matches(event, rule["where"]):
                        continue
                    if pending and event["timestamp_ms"] - pending[0]["timestamp_ms"] > window:
                        alerts.append(make_alert(rule, pending))
                        pending = []
                    pending.append(event)
                if pending:
                    alerts.append(make_alert(rule, pending))
            else:
                starts = []
                for event in bucket:
                    starts = [start for start in starts if event["timestamp_ms"] - start["timestamp_ms"] <= window]
                    if matches(event, rule["then"]):
                        # Equal-resolution timestamps cannot establish before/after order.
                        eligible = [start for start in starts if start["timestamp_ms"] < event["timestamp_ms"]]
                        if eligible:
                            # Nearest preceding qualifying request, with every matched confirmation retained.
                            alerts.append(make_alert(rule, [eligible[-1], event]))
                    if matches(event, rule["first"]):
                        starts.append(event)
    unique = {alert["id"]: alert for alert in alerts}
    alerts = sorted(unique.values(), key=lambda item: (item["start"], item["rule_id"], item["id"]))
    if suppressions and as_of is None:
        raise ValueError("suppression evaluation requires explicit as_of")
    reference = parse_time(as_of) if suppressions else None
    for suppression in suppressions:
        required = {"id", "rule_id", "host", "reason", "expires_at"}
        if not required <= set(suppression) or not all(suppression[key] for key in required):
            raise ValueError("incomplete suppression")
        if any(char in suppression["host"] for char in "*?[]"):
            raise ValueError("suppression host must be exact")
        if parse_time(suppression["expires_at"]) <= reference:
            continue
        for alert in alerts:
            if alert["rule_id"] == suppression["rule_id"] and alert["hosts"] == [suppression["host"]]:
                alert["suppressed"] = True
                alert["suppression"] = suppression
    return alerts
