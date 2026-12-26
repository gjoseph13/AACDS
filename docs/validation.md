# AACDS v0.1 validation

Verification date: December 25, 2026

The archived Part 1 detector was executed without changing its source. The test suite uses temporary directories and fictional logs. The threshold variation test changes only a temporary copy.

Environment: Python 3.12.16. Standard library only.

Original detector SHA-256: `47c777704b1a4dcb18ad446b8a764a07454bcb4590907cc541f6ee6d083fa32c`.

## Regression test output

Command: `python3 -m unittest discover -s tests -v`

```text
test_below_threshold (test_detector.DetectorTests.test_below_threshold) ... ok
test_configurable_threshold (test_detector.DetectorTests.test_configurable_threshold) ... ok
test_default_threshold_and_incident (test_detector.DetectorTests.test_default_threshold_and_incident) ... ok
test_exact_five_minute_boundary (test_detector.DetectorTests.test_exact_five_minute_boundary) ... ok
test_invalid_outcome_rejected (test_detector.DetectorTests.test_invalid_outcome_rejected) ... ok
test_outside_five_minute_window (test_detector.DetectorTests.test_outside_five_minute_window) ... ok
test_two_sources_and_evidence_hashes (test_detector.DetectorTests.test_two_sources_and_evidence_hashes) ... ok
test_unchanged_log_does_not_duplicate_records (test_detector.DetectorTests.test_unchanged_log_does_not_duplicate_records) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.641s

OK
```

The suite verifies both the matching and nonmatching login scenarios, the configurable detection threshold, five-minute window boundaries, JSON records, full-log evidence hashes, duplicate prevention, and invalid outcome handling.

## Bundled sample demonstration

First run:
```text
Read 10 login events. Found 2 source(s) to review.
ALERT 198.51.100.23: saved incidents/AACDS-a71e10983573.json
ALERT 203.0.113.50: saved incidents/AACDS-6f767176397f.json
```

Second run, unchanged input:
```text
Read 10 login events. Found 2 source(s) to review.
ALREADY RECORDED 198.51.100.23: incidents/AACDS-a71e10983573.json
ALREADY RECORDED 203.0.113.50: incidents/AACDS-6f767176397f.json
```

Both runs use fictional documentation IP addresses; the generated IDs vary between independent runs.

The test results apply to this version of the detector, not to any uninspected changes on another computer.
