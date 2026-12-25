"""The mystery page: every record is there, and the story it tells is what the recording says."""

import base64
import gzip
import io
import json
import re
import unittest
import zipfile
from collections import Counter

from clues.build import HERE, page
from clues.records import KINDS, MACHINES, pack, records
from endpointlab.store import ROOT


class Clues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with zipfile.ZipFile(ROOT / "data/raw/wmi-account.zip") as archive:
            text = io.BytesIO(archive.read(archive.namelist()[0]))
        cls.raw = sorted((json.loads(line) for line in text if line.strip()), key=lambda r: r["@timestamp"])
        cls.rows = list(records())

    def test_every_record_is_kept_in_order(self):
        self.assertEqual(len(self.rows), 12_278)
        self.assertEqual(Counter(r["code"] for r in self.rows), Counter(r["EventID"] for r in self.raw))
        self.assertEqual([r["code"] for r in self.rows], [r["EventID"] for r in self.raw])
        self.assertTrue(all(a["at"] <= b["at"] for a, b in zip(self.rows, self.rows[1:])))
        self.assertTrue(all(r["text"] and 0 <= r["kind"] < len(KINDS) and r["where"] in MACHINES.values() for r in self.rows))

    def test_the_story_is_in_the_original_fields(self):
        """Read straight from the recording, without the page's sentences."""
        on6 = [r for r in self.raw if r["Hostname"].lower().startswith("workstation6")]
        made = next(r for r in on6 if r["EventID"] == 4720)
        refused = next(r for r in on6 if r["EventID"] == 4724)
        gone = next(r for r in on6 if r["EventID"] == 4726)
        self.assertEqual({made["TargetUserName"], gone["TargetUserName"]}, {"backdoor"})
        self.assertEqual(made["TargetSid"], gone["TargetSid"])
        self.assertEqual(made["SubjectLogonId"], gone["SubjectLogonId"])
        self.assertEqual(refused["EventType"], "AUDIT_FAILURE")
        self.assertEqual((made["@timestamp"], gone["@timestamp"]), ("2020-09-14T12:06:03.907Z", "2020-09-14T12:06:03.910Z"))
        order = next(r for r in self.raw if r["EventID"] == 1 and "/node:WORKSTATION6" in r["CommandLine"])
        self.assertTrue(order["Hostname"].lower().startswith("workstation5"))
        self.assertIn("pgustavo", order["User"])
        self.assertLess(order["@timestamp"], made["@timestamp"])

    def test_nothing_is_lost_in_packing(self):
        data = json.loads(gzip.decompress(base64.b64decode(pack(self.rows))))
        at, back = 0, []
        for i, gap in enumerate(data["at"]):
            at += gap
            back.append({"at": at, "where": data["wheres"][data["where"][i]], "who": data["whos"][data["who"][i]], "kind": data["kind"][i], "text": data["texts"][data["text"][i]], "code": data["code"][i]})
        self.assertEqual(back, self.rows)

    def test_the_committed_page_is_current(self):
        # Two versions of zlib can squeeze the same records into different bytes, so compare what's inside.
        def opened(text):
            before, packed, after = re.split(r'const PACKED="([^"]+)"', text)
            return before, gzip.decompress(base64.b64decode(packed)), after

        self.assertEqual(opened((HERE / "index.html").read_text(encoding="utf-8")), opened(page()))


if __name__ == "__main__":
    unittest.main()
