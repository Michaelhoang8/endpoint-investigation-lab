"""Normalize captured Windows telemetry without silently inventing event times."""
from datetime import datetime, timezone
import hashlib
import json
import re


class InvalidEvent(ValueError):
    """The input cannot safely enter the normalized event table."""


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def parse_time(value, *, explicit_utc=False):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing timestamp")
    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        if not explicit_utc:
            raise ValueError("naive local timestamp")
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def text(row, *keys):
    for key in keys:
        value = row.get(key)
        if value is not None and str(value).strip() not in ("", "-"):
            return str(value).strip()
    return ""


def argument(command, option):
    match = re.search(r"(?:^|\s)" + re.escape(option) + r'\s+(?:"([^"]+)"|(\S+))', command, re.I)
    return (match.group(1) or match.group(2)).strip('"') if match else ""


def normalize(row, scenario, line, aliases=None):
    if not isinstance(row, dict):
        raise InvalidEvent("event must be a JSON object")
    host = text(row, "Hostname", "Computer").casefold()
    provider = text(row, "SourceName", "ProviderName")
    if not host or not provider:
        raise InvalidEvent("missing endpoint host or event provider")
    try:
        if isinstance(row.get("EventID"), bool):
            raise ValueError()
        code = int(str(row["EventID"]))
    except (KeyError, TypeError, ValueError) as error:
        raise InvalidEvent("invalid EventID") from error
    if code < 0:
        raise InvalidEvent("negative EventID")
    timestamp = None
    time_basis = "unresolved"
    warnings = []
    for key, basis, explicit in [
        ("@timestamp", "capture_utc", False),
        ("UtcTime", "sysmon_utc", True),
        ("TimeCreated", "event_utc", False),
    ]:
        if row.get(key):
            try:
                timestamp = parse_time(row[key], explicit_utc=explicit)
                time_basis = basis
                break
            except ValueError:
                warnings.append(f"unusable_{key}")
    if timestamp is None:
        warnings.append("no_timezone_resolved_timestamp")
    if timestamp and row.get("UtcTime"):
        try:
            skew = abs((timestamp - parse_time(row["UtcTime"], explicit_utc=True)).total_seconds())
            if skew > 5:
                warnings.append("capture_sysmon_difference_over_5s")
        except ValueError:
            warnings.append("invalid_sysmon_time")

    command = text(row, "CommandLine")
    task_name = text(row, "TaskName") or argument(command, "/tn")
    remote = argument(command, "/s")
    node = re.search(r"/node:\s*[\"']?([^\s\"']+)", command, re.I)
    if node:
        remote = node.group(1)
    target_host = host
    if remote:
        # Cross-host resolution is explicit and scoped to this captured lab.
        target_host = (aliases or {}).get(remote.casefold(), "")
        if not target_host:
            warnings.append("unresolved_remote_host")
    account_name = text(row, "TargetUserName")
    account = re.search(r"\bnet(?:1|\.exe)?\s+user\s+(?:/add\s+)?([^\s/\"]+)", command, re.I)
    if account and re.search(r"(?:^|\s)/add(?:\s|$|\")", command, re.I):
        account_name = account.group(1)
    fields = {
        "image": text(row, "Image", "SourceImage", "NewProcessName"),
        "parent_image": text(row, "ParentImage", "ParentProcessName"),
        "command_line": command,
        "process_guid": text(row, "ProcessGuid", "SourceProcessGUID").casefold(),
        "parent_guid": text(row, "ParentProcessGuid").casefold(),
        "target_image": text(row, "TargetImage"),
        "target_host": target_host,
        "task_name": task_name.casefold().lstrip("\\"),
        "account_name": account_name.casefold(),
        "user": text(row, "User", "SubjectUserName", "AccountName"),
        "granted_access": text(row, "GrantedAccess"),
        "channel": text(row, "Channel"),
        "record_number": text(row, "RecordNumber", "EventRecordID"),
    }
    event_id = hashlib.sha256((scenario + "\n" + canonical(row)).encode()).hexdigest()[:24]
    delta = timestamp - datetime(1970, 1, 1, tzinfo=timezone.utc) if timestamp else None
    timestamp_ms = delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds // 1000 if delta else (0 if timestamp else None)
    return {
        "id": event_id, "scenario": scenario, "line": line, "host": host,
        "provider": provider, "event_code": code,
        "recorded_at": timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z") if timestamp else None,
        "timestamp_ms": timestamp_ms,
        "time_basis": time_basis, "warnings": warnings, **fields,
    }
