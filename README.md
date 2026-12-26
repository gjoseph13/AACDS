# Adaptive AI Cyber Defense System (AACDS)

**v0.1 | Rule-Based Cyber Defense Prototype**

Author: Giovanni M. Joseph, Information Technology (Network Security), Towson University

AACDS is an independent cybersecurity lab designed to explore how authentication logs can support incident detection and analyst review. Version 0.1 detects repeated failed login attempts in a simulated CSV log, generates structured incident reports, and preserves the input evidence for manual investigation.

The long-term goal is to explore adaptive and AI-assisted analysis. This release uses rule-based detection only.

## What v0.1 does

- Reads local authentication events from a fictional CSV dataset.
- Flags a source IP when at least three failed logins occur within five minutes.
- Records the matching timestamps, usernames, source IP, detection rule, and incident status in JSON.
- Preserves a byte-identical copy of the full source CSV and records its SHA-256 digest.
- Reuses an existing incident for the same alert and unchanged input when the stored evidence still matches.
- Leaves containment and account decisions to a human analyst.

## Detection workflow

```mermaid
flowchart LR
    A[Simulated CSV logs] --> B[Parse and sort events]
    B --> C[Group failed logins by IP]
    C --> D{3 failures within 5 minutes?}
    D -->|No| E[No alert]
    D -->|Yes| F[Check existing incident]
    F -->|Unchanged alert already saved| G[Reuse incident]
    F -->|New alert| H[Write JSON and evidence copy]
    H --> I[Record SHA-256 digest]
    I --> J[Human review]
```

## Repository structure

```text
AACDS-v0.1/
├── aacds_part1.py            # Original Part 1 detector
├── data/
│   └── sample_logins.csv     # Fictional authentication events
├── tests/
│   └── test_detector.py      # Repeatable regression tests
├── docs/
│   ├── validation.md        # Recorded release test results
│   └── part-1-original-notes.txt
├── .gitignore
└── README.md
```

The detector creates `incidents/` and `evidence/` locally when alerts are saved. These runtime folders are ignored by Git.

## Getting started

Requirements: Python 3. The project uses only Python's standard library. The release tests were run with Python 3.12.16.

From the repository directory, run:

```bash
python3 aacds_part1.py
```

The bundled sample contains ten fictional login events. Two source IPs meet the detection rule:

| Source IP | Alert time (UTC) | Failed attempts at alert |
| --- | --- | --- |
| 198.51.100.23 | 12:04 | 3 |
| 203.0.113.50 | 12:09 | 3 |

The detector produces two JSON records and two evidence CSVs. Incident filenames contain randomly generated identifiers. On an unchanged second run, the expected behavior is to report both alerts as `ALREADY RECORDED` without duplicating the files.

If the sample CSV is missing, the detector creates its original seven-event sample automatically.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

The tests create temporary copies of the detector and sample data, so they do not change existing local incident records. See [validation results](docs/validation.md).

## Current limitations

- The prototype processes a local CSV once per run. It does not monitor live endpoints or network traffic.
- It generates at most one alert per source IP per run. A changed input CSV is treated as a new input.
- An alert identifies a condition worth reviewing, not proof of an attack.
- SHA-256 supports evidence-integrity checks. The prototype does not establish a formal forensic chain of custody.
- No AI learning, automated containment, IP blocking, SIEM integration, or production deployment is implemented in v0.1.
- All sample data is fictional and uses documentation IP ranges. Do not publish real authentication logs or sensitive information.

## Roadmap

- Version 0.2: Add structured incident review and disposition.
- Later: Explore Wazuh integration and continuous monitoring in a controlled lab.
- Later: Develop testable severity scoring and AI-assisted analysis, with human approval for consequential actions.

## Project history

Part 1 was documented as completed on November 5, 2026. The original detector is preserved in this release. The v0.1 packaging adds a public-facing README, a reproducible dataset, and regression tests; the packaging and tests were prepared with AI assistance.
