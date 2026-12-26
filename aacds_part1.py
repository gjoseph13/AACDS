"""AACDS Part 1: detect repeated failed logins in a simulated CSV log.

Run: python3 aacds_part1.py
Only Python's built-in modules are used. This program reads local files only.
"""

import csv
import hashlib
import json
import shutil
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4


ROOT = Path(__file__).resolve().parent
LOG_PATH = ROOT / "data" / "sample_logins.csv"
INCIDENTS_DIR = ROOT / "incidents"
EVIDENCE_DIR = ROOT / "evidence"
THRESHOLD = 3
WINDOW = timedelta(minutes=5)

SAMPLE_LOG = """timestamp,source_ip,username,outcome
2026-09-24T12:00:00Z,192.0.2.10,gio,success
2026-09-24T12:01:00Z,198.51.100.23,admin,failure
2026-09-24T12:01:30Z,192.0.2.10,gio,failure
2026-09-24T12:02:00Z,198.51.100.23,admin,failure
2026-09-24T12:03:00Z,192.0.2.10,gio,success
2026-09-24T12:04:00Z,198.51.100.23,admin,failure
2026-09-24T12:06:00Z,198.51.100.23,admin,failure
"""


def read_events(path):
    """Turn each CSV row into a login event with a row number for review."""
    events = []
    with path.open(newline="", encoding="utf-8") as log_file:
        reader = csv.DictReader(log_file)
        required = {"timestamp", "source_ip", "username", "outcome"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("CSV needs timestamp, source_ip, username, outcome columns")
        for row_number, row in enumerate(reader, start=2):
            timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError(f"Row {row_number}: timestamp needs a timezone")
            if row["outcome"] not in {"success", "failure"}:
                raise ValueError(f"Row {row_number}: outcome needs success or failure")
            events.append({
                "csv_row": row_number,
                "timestamp": timestamp,
                "source_ip": row["source_ip"],
                "username": row["username"],
                "outcome": row["outcome"],
            })
    return sorted(events, key=lambda event: event["timestamp"])


def find_alerts(events):
    """Flag the first time each source reaches the threshold in the window."""
    failures_by_ip = {}
    alerted_ips = set()
    alerts = []

    for event in events:
        if event["outcome"] != "failure":
            continue
        ip = event["source_ip"]
        recent = failures_by_ip.setdefault(ip, deque())
        recent.append(event)
        while event["timestamp"] - recent[0]["timestamp"] > WINDOW:
            recent.popleft()
        if len(recent) >= THRESHOLD and ip not in alerted_ips:
            alerts.append({"source_ip": ip, "events": list(recent)})
            alerted_ips.add(ip)
    return alerts


def sha256(path):
    """Fingerprint a file so later changes to its bytes are detectable."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def detection_rule():
    return (
        f"{THRESHOLD} failed logins from one source IP "
        f"within {int(WINDOW.total_seconds() // 60)} minutes"
    )


def existing_incident(alert, original_log):
    """Find a saved incident for this alert and this exact input log."""
    if not INCIDENTS_DIR.exists():
        return None
    log_hash = sha256(original_log)
    alert_time = alert["events"][-1]["timestamp"].isoformat()
    for path in INCIDENTS_DIR.glob("*.json"):
        record = json.loads(path.read_text(encoding="utf-8"))
        evidence = record.get("evidence") or {}
        evidence_path = ROOT / evidence.get("file", "")
        if (
            record.get("source_ip") == alert["source_ip"]
            and record.get("alert_time_utc") == alert_time
            and record.get("detection_rule") == detection_rule()
            and evidence.get("sha256") == log_hash
            and evidence_path.is_file()
            and sha256(evidence_path) == log_hash
        ):
            return path
    return None


def save_incident(alert, original_log):
    """Keep a copy of the full source log and a dated incident record."""
    INCIDENTS_DIR.mkdir(exist_ok=True)
    EVIDENCE_DIR.mkdir(exist_ok=True)
    incident_id = f"AACDS-{uuid4().hex[:12]}"
    evidence_path = EVIDENCE_DIR / f"{incident_id}-source.csv"
    shutil.copyfile(original_log, evidence_path)
    digest = sha256(evidence_path)
    if digest != sha256(original_log):
        evidence_path.unlink()
        raise OSError("Evidence copy does not match source log")

    record = {
        "incident_id": incident_id,
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "needs_human_review",
        "detection_rule": detection_rule(),
        "source_ip": alert["source_ip"],
        "first_failure_utc": alert["events"][0]["timestamp"].isoformat(),
        "alert_time_utc": alert["events"][-1]["timestamp"].isoformat(),
        "observed_failures_at_alert": len(alert["events"]),
        "matching_events": [
            {
                "csv_row": event["csv_row"],
                "timestamp_utc": event["timestamp"].isoformat(),
                "username": event["username"],
                "outcome": event["outcome"],
            }
            for event in alert["events"]
        ],
        "evidence": {
            "file": f"evidence/{evidence_path.name}",
            "sha256": digest,
            "description": "Copy of the complete input CSV at detection time",
        },
        "automated_action": "none",
    }
    incident_path = INCIDENTS_DIR / f"{incident_id}.json"
    incident_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return incident_path


def main():
    LOG_PATH.parent.mkdir(exist_ok=True)
    if not LOG_PATH.exists():
        LOG_PATH.write_text(SAMPLE_LOG, encoding="utf-8")
        print(f"Created sample log: {LOG_PATH.relative_to(ROOT)}")

    events = read_events(LOG_PATH)
    alerts = find_alerts(events)
    print(f"Read {len(events)} login events. Found {len(alerts)} source(s) to review.")
    for alert in alerts:
        prior_path = existing_incident(alert, LOG_PATH)
        if prior_path is not None:
            print(f"ALREADY RECORDED {alert['source_ip']}: {prior_path.relative_to(ROOT)}")
            continue
        incident_path = save_incident(alert, LOG_PATH)
        print(f"ALERT {alert['source_ip']}: saved {incident_path.relative_to(ROOT)}")
    if not alerts:
        print("No incident record needed for this log.")


if __name__ == "__main__":
    main()
