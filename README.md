# AWS CloudTrail Incident Triage, Containment Runbook & Threat Model

A lightweight Python (standard library only) CloudTrail log triage tool paired with an incident containment runbook and a 1-page STRIDE threat model for an AWS workload. Designed to run locally or in keyless GitHub Actions CI with $0 AWS spend.

![AWS CloudTrail IR Triage summary card showing GitHub Actions CI run log, five detection rules mapped to MITRE ATT&CK and CIS AWS, containment runbook, and STRIDE threat model](docs/cloudtrail-ir-overview.png)

## Detections Implemented

| Rule ID | Severity | Mapping | Trigger |
| --- | --- | --- | --- |
| `IR-LOG-TAMPER` | CRITICAL | MITRE T1562.008 / CIS AWS 3.1 | `StopLogging` or `DeleteTrail` on CloudTrail |
| `IR-PRIV-ESC` | CRITICAL | MITRE T1098.003 / CIS AWS 1.16 | `AttachUserPolicy` / `AttachRolePolicy` with Admin or PowerUser |
| `IR-PERSIST-KEY` | HIGH | MITRE T1098.001 / CIS AWS 1.14 | IAM `CreateAccessKey` activity (including cross-user persistence) |
| `IR-STORAGE-EXPOSURE` | HIGH | MITRE T1530 / CIS AWS 2.1.4 | `DeleteBucketPublicAccessBlock` or weakened public access flags |
| `IR-ROOT-ACTIVITY` | MEDIUM | CIS AWS 1.7 / SOC 2 CC6.1 | Any API call made by the AWS Root account |

## Repository Contents

- `triage_cloudtrail.py`: Parses CloudTrail JSON (`Records`), redacts 12-digit AWS account IDs automatically, ranks alerts by severity and timestamp, and generates JSON + Markdown triage reports.
- `docs/CONTAINMENT-RUNBOOK.md`: Step-by-step cloud incident triage, containment, evidence preservation, and post-incident follow-up runbook.
- `docs/THREAT-MODEL.md`: 1-page STRIDE threat model mapping trust boundaries, threat scenarios, and preventive/detective controls.
- `fixtures/sample_cloudtrail_events.json`: 7-event fixture (2 benign ops + 5 incident alerts) verifying detection accuracy and low false positives.
- `tests/test_triage_cloudtrail.py` and `.github/workflows/ci.yml`: Automated `pytest` suite and CI evidence artifact upload.

## Quick Start

    python -m venv .venv
    .venv/Scripts/python.exe -m pip install -r requirements.txt
    .venv/Scripts/python.exe -m pytest -v
    .venv/Scripts/python.exe triage_cloudtrail.py --input fixtures/sample_cloudtrail_events.json --out-prefix evidence/sample_triage