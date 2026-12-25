"""Put every record from one recorded minute into plain words. Nothing is left out, and nothing is added.

python -m clues.records
"""

import base64
import gzip
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
KINDS = ["A program started", "A program closed", "Someone signed in or out", "An account changed", "A program looked at another one",
         "A setting was read or changed", "The network was used", "A file changed", "The firewall changed", "A program loaded a part", "Something else"]
STARTED, CLOSED, SIGNED, ACCOUNT, LOOKED, SETTING, NETWORK, FILE, FIREWALL, LOADED, OTHER = range(11)
MACHINES = {"workstation5": "Computer 5", "workstation6": "Computer 6", "mordordc": "The main server"}


def name(path):
    path = (path or "").strip().rstrip("\\")
    return path.split("\\")[-1] or path


def who(row):
    # Sysmon signs every record as itself, so without a User field nobody knows whose program it was.
    signed = "" if "Sysmon" in row["Channel"] else row.get("AccountName")
    user = row.get("User") or row.get("SubjectUserName") or signed or row.get("TargetUserName") or ""
    if row["EventID"] in (4624, 4627, 4634, 4648, 4768, 4769):
        user = row.get("TargetUserName") or user
    user = user.split("\\")[-1].split("@")[0].strip()
    if user.lower() in ("", "-", "none"):
        return "Not recorded"
    if user.upper() in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1", "UMFD-0") or user.endswith("$"):
        return "Windows itself"
    return user


def say(row):
    """(kind, sentence) for one record."""
    code, channel = row["EventID"], row["Channel"]
    sysmon = "Sysmon" in channel
    get = lambda *keys: next((str(row[k]).strip() for k in keys if row.get(k) not in (None, "", "-")), "")  # noqa: E731
    program = name(get("Image", "ProcessName", "Application", "SourceImage", "NewProcessName")) or "Something"
    if sysmon and code == 1:
        return STARTED, f"{name(get('ParentImage')) or 'Something'} started {program}, with the words: {get('CommandLine')}"
    if code == 4688:
        line = get("CommandLine")
        return STARTED, f"{name(get('ParentProcessName')) or 'Something'} started {name(get('NewProcessName'))}" + (f", with the words: {line}" if line else "")
    if sysmon and code == 5:
        return CLOSED, f"{program} closed"
    if code == 4689:
        status = get("Status")
        return CLOSED, f"{program} closed" + (f" with error {int(status, 16)}" if status and int(status, 16) else "")
    if code == 4624:
        ip = get("IpAddress")
        return SIGNED, f"{get('TargetUserName')} signed in" + (f" from {ip}" if ip else "")
    if code == 4634:
        return SIGNED, f"{get('TargetUserName')} signed out"
    if code in (4627, 4672):
        return SIGNED, f"{get('TargetUserName', 'SubjectUserName')} was given {'groups' if code == 4627 else 'special rights'} at sign-in"
    if code == 4648:
        return SIGNED, f"{get('SubjectUserName')} signed in as {get('TargetUserName')} with a password"
    if code in (4768, 4769):
        return SIGNED, f"{get('TargetUserName').split('@')[0]} asked the main server for a {'sign-in' if code == 4768 else 'service'} ticket"
    account = {4720: "made a new account called", 4726: "deleted the account called"}
    if code in account:
        return ACCOUNT, f"{get('SubjectUserName')} {account[code]} {get('TargetUserName')}"
    if code == 4724:
        return ACCOUNT, f"{get('SubjectUserName')} tried to set the new account’s password" + (", and Windows refused it" if row.get("EventType") == "AUDIT_FAILURE" else "")
    if code in (4728, 4729):
        return ACCOUNT, f"{get('SubjectUserName')} {'put the new account in' if code == 4728 else 'took the new account out of'} the basic group for this computer"
    if code == 4739:
        return ACCOUNT, "The password rules for this computer were set again"
    if sysmon and code == 10:
        return LOOKED, f"{name(get('SourceImage'))} looked at {name(get('TargetImage'))}"
    if sysmon and code == 8:
        return LOOKED, f"{name(get('SourceImage'))} started work inside {name(get('TargetImage'))}"
    if code in (4690, 4703, 4674, 4673, 4670):
        text = {4690: "shared a handle with another program", 4703: "had its rights adjusted", 4674: "used something that needs special rights", 4673: "used a special right", 4670: "had its permissions changed"}
        return LOOKED, f"{program} {text[code]}"
    if sysmon and code in (12, 13, 14):
        what = {"CreateKey": "made", "DeleteKey": "deleted", "DeleteValue": "deleted", "SetValue": "changed"}.get(get("EventType").split(" ")[-1], "changed")
        return SETTING, f"{program} {what} the setting {get('TargetObject')}"
    if code in (4656, 4658, 4663):
        text = {4656: "asked to open", 4658: "finished with", 4663: "used"}
        return SETTING, f"{program} {text[code]} {get('ObjectName') or 'something it had open'}"
    if sysmon and code == 3 or code == 5156:
        return NETWORK, f"{program} connected to {get('DestinationIp', 'DestAddress')}, port {get('DestinationPort', 'DestPort')}"
    if sysmon and code == 22:
        return NETWORK, f"{program} looked up the address of {get('QueryName')}"
    if code in (5154, 5158):
        return NETWORK, f"{program} {'listened on' if code == 5154 else 'opened'} port {get('SourcePort')}"
    if code in (5140, 5145):
        return NETWORK, f"{get('SubjectUserName')} opened the shared folder {get('ShareName')}" + (f", {get('RelativeTargetName')}" if get("RelativeTargetName") not in ("", "\\") else "")
    if sysmon and code in (17, 18):
        return NETWORK, f"{program} {'made' if code == 17 else 'used'} a pipe for talking to another program"
    if sysmon and code in (2, 11, 15, 23):
        text = {2: "changed the date on", 11: "made", 15: "made", 23: "deleted"}
        return FILE, f"{program} {text[code]} {get('TargetFilename')}"
    if sysmon and code == 9:
        return FILE, f"{program} read the disk directly"
    if code in (5447, 4957, 4954) or "Firewall" in channel:
        text = {5447: "A firewall filter was changed", 4957: "A firewall rule didn’t apply", 4954: "The firewall’s settings were set again"}
        return FIREWALL, text.get(code, "The firewall’s settings were set again")
    if sysmon and code == 7:
        return LOADED, f"{program} loaded {name(get('ImageLoaded'))}"
    if "PowerShell" in channel:
        words = re.sub(r"\s+", " ", get("Payload", "Message")).strip()
        found = re.match(r"(?:Pipeline execution details for command line: ?|CommandInvocation\()([^.)]{2,90})", words)
        return OTHER, f"PowerShell ran {found[1].strip()}" if found else "PowerShell ran a command"
    first = re.split(r"[\r\n]", get("Message"))[0].strip()[:160]
    return OTHER, first or f"Windows wrote down event {code}"


def records():
    with zipfile.ZipFile(ROOT / "data/raw/wmi-account.zip") as archive:
        rows = [json.loads(line) for member in archive.namelist() for line in archive.open(member) if line.strip()]
    rows.sort(key=lambda r: r["@timestamp"])
    clock = lambda r: datetime.strptime(r["@timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()  # noqa: E731
    start = clock(rows[0])
    for r in rows:
        kind, text = say(r)
        host = next(v for k, v in MACHINES.items() if r["Hostname"].lower().startswith(k))
        yield {"at": round((clock(r) - start) * 1000), "where": host, "who": who(r), "kind": kind, "text": text, "code": r["EventID"]}


def pack(rows):
    """Columns with every sentence stored once, then squeezed."""
    wheres, whos, texts = list(MACHINES.values()), sorted({r["who"] for r in rows}), {}
    out = {"start": "2020-09-14T12:05:46.455Z", "kinds": KINDS, "wheres": wheres, "whos": whos, "at": [], "where": [], "who": [], "kind": [], "code": [], "text": []}
    last = 0
    for r in rows:
        out["at"].append(r["at"] - last)
        last = r["at"]
        out["where"].append(wheres.index(r["where"]))
        out["who"].append(whos.index(r["who"]))
        out["kind"].append(r["kind"])
        out["code"].append(r["code"])
        out["text"].append(texts.setdefault(r["text"], len(texts)))
    out["texts"] = list(texts)
    return base64.b64encode(gzip.compress(json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode(), 9, mtime=0)).decode()


if __name__ == "__main__":
    import collections

    rows = list(records())
    print(len(rows), "records,", len({r["text"] for r in rows}), "different sentences,", len(pack(rows)) // 1024, "KB packed")
    print(collections.Counter(KINDS[r["kind"]] for r in rows))
    print(collections.Counter(r["who"] for r in rows))
    seen = set()
    for r in rows:
        if r["code"] not in seen:
            seen.add(r["code"])
            print(r["code"], r["who"], "|", r["text"][:150])
