import json
from pathlib import Path

from triage_cloudtrail import redact_text, triage_records


def test_redact_text_masks_account_id():
    raw = "arn:aws:iam::123456789012:user/ci-builder"
    assert redact_text(raw) == "arn:aws:iam::REDACTED_ACCOUNT_ID:user/ci-builder"


def test_triage_sample_cloudtrail_events():
    payload = json.loads(
        Path("fixtures/sample_cloudtrail_events.json").read_text(encoding="utf-8")
    )
    report = triage_records(payload["Records"], source_name="sample")

    assert report["summary"]["events_evaluated"] == 7
    assert report["summary"]["total_alerts"] == 5
    assert report["summary"]["by_severity"] == {
        "CRITICAL": 2,
        "HIGH": 2,
        "MEDIUM": 1,
        "LOW": 0,
    }
    serialized = json.dumps(report)
    assert "123456789012" not in serialized
    assert "REDACTED_ACCOUNT_ID" in serialized