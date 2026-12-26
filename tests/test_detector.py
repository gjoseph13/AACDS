"""Regression tests for the archived AACDS v0.1 detector.

All runs use temporary directories and fictional records; no network access.
"""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

PROJECT = pathlib.Path(__file__).resolve().parents[1]
DETECTOR = PROJECT / "aacds_part1.py"
SAMPLE = (PROJECT / "data" / "sample_logins.csv").read_text(encoding="utf-8")
HEADER = "timestamp,source_ip,username,outcome\n"
ONE_SOURCE = "\n".join(SAMPLE.splitlines()[:8]) + "\n"
BELOW_THRESHOLD = (ONE_SOURCE
    .replace("12:04:00Z,198.51.100.23,admin,failure",
             "12:04:00Z,198.51.100.23,admin,success")
    .replace("12:06:00Z,198.51.100.23,admin,failure",
             "12:06:00Z,198.51.100.23,admin,success"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aacds-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.script = self.root / DETECTOR.name
        shutil.copy2(DETECTOR, self.script)
        self.log = self.root / "data" / "sample_logins.csv"
        self.log.parent.mkdir()

    def set_log(self, text):
        self.log.write_text(text, encoding="utf-8")

    def run_detector(self, *, check=True):
        return subprocess.run(
            [sys.executable, str(self.script)], cwd=self.root,
            capture_output=True, text=True, check=check
        )

    def records(self):
        return sorted((self.root / "incidents").glob("*.json"))

    def evidence(self):
        return sorted((self.root / "evidence").glob("*.csv"))

    def validate_record(self, record, ip, timestamp, username, threshold=3):
        self.assertEqual(record["source_ip"], ip)
        self.assertEqual(record["alert_time_utc"], f"2026-09-24T{timestamp}+00:00")
        self.assertEqual(record["observed_failures_at_alert"], threshold)
        self.assertEqual(
            record["detection_rule"],
            f"{threshold} failed logins from one source IP within 5 minutes",
        )
        self.assertEqual(record["status"], "needs_human_review")
        self.assertEqual(record["automated_action"], "none")
        events = record["matching_events"]
        self.assertEqual(len(events), threshold)
        self.assertTrue(all(e["username"] == username and e["outcome"] == "failure"
                            for e in events))
        evidence = self.root / record["evidence"]["file"]
        self.assertEqual(evidence.read_bytes(), self.log.read_bytes())
        self.assertEqual(record["evidence"]["sha256"], digest(evidence))
        self.assertEqual(record["evidence"]["sha256"], digest(self.log))

    def test_below_threshold(self):
        self.set_log(BELOW_THRESHOLD)
        self.assertIn("Found 0 source(s) to review.", self.run_detector().stdout)
        self.assertEqual(self.records(), [])
        self.assertEqual(self.evidence(), [])

    def test_configurable_threshold(self):
        self.set_log(BELOW_THRESHOLD)
        code = self.script.read_text(encoding="utf-8")
        self.assertIn("THRESHOLD = 3", code)
        self.script.write_text(code.replace("THRESHOLD = 3", "THRESHOLD = 2"),
                               encoding="utf-8")
        self.assertIn("Found 1 source(s) to review.", self.run_detector().stdout)
        self.assertEqual(len(self.records()), 1)
        self.validate_record(json.loads(self.records()[0].read_text()),
                             "198.51.100.23", "12:02:00", "admin", threshold=2)

    def test_default_threshold_and_incident(self):
        self.set_log(ONE_SOURCE)
        self.assertIn("Found 1 source(s) to review.", self.run_detector().stdout)
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(len(self.evidence()), 1)
        self.validate_record(json.loads(self.records()[0].read_text()),
                             "198.51.100.23", "12:04:00", "admin")

    def test_two_sources_and_evidence_hashes(self):
        self.set_log(SAMPLE)
        self.assertIn("Read 10 login events. Found 2 source(s) to review.",
                      self.run_detector().stdout)
        self.assertEqual(len(self.records()), 2)
        self.assertEqual(len(self.evidence()), 2)
        by_ip = {}
        for path in self.records():
            rec = json.loads(path.read_text())
            by_ip[rec["source_ip"]] = rec
        self.assertEqual(set(by_ip), {"198.51.100.23", "203.0.113.50"})
        self.validate_record(by_ip["198.51.100.23"],
                             "198.51.100.23", "12:04:00", "admin")
        self.validate_record(by_ip["203.0.113.50"],
                             "203.0.113.50", "12:09:00", "testuser")

    def test_unchanged_log_does_not_duplicate_records(self):
        self.set_log(SAMPLE)
        self.run_detector()
        before = {p.name: digest(p) for p in self.records() + self.evidence()}
        self.assertEqual(len(before), 4)
        output = self.run_detector().stdout
        self.assertEqual(output.count("ALREADY RECORDED"), 2)
        after = {p.name: digest(p) for p in self.records() + self.evidence()}
        self.assertEqual(before, after)

    def test_outside_five_minute_window(self):
        self.set_log(HEADER +
            "2026-09-24T12:00:00Z,192.0.2.40,analyst,failure\n"
            "2026-09-24T12:03:00Z,192.0.2.40,analyst,failure\n"
            "2026-09-24T12:06:00Z,192.0.2.40,analyst,failure\n")
        self.assertIn("Found 0 source(s) to review.", self.run_detector().stdout)
        self.assertEqual(self.records(), [])

    def test_exact_five_minute_boundary(self):
        self.set_log(HEADER +
            "2026-09-24T12:00:00Z,192.0.2.40,analyst,failure\n"
            "2026-09-24T12:03:00Z,192.0.2.40,analyst,failure\n"
            "2026-09-24T12:05:00Z,192.0.2.40,analyst,failure\n")
        self.assertIn("Found 1 source(s) to review.", self.run_detector().stdout)
        self.validate_record(json.loads(self.records()[0].read_text()),
                             "192.0.2.40", "12:05:00", "analyst")

    def test_invalid_outcome_rejected(self):
        self.set_log(HEADER +
            "2026-09-24T12:00:00Z,192.0.2.40,analyst,unknown\n")
        result = self.run_detector(check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outcome needs success or failure", result.stderr)
        self.assertEqual(self.records(), [])


if __name__ == "__main__":
    unittest.main()
