"""AWS CloudTrail Incident Triage Utility.

Parses AWS CloudTrail JSON logs ({"Records": [...]}) to flag high-risk
identity, logging, and storage events, maps each alert to MITRE ATT&CK and
CIS controls, masks 12-digit AWS account IDs automatically, and writes JSON
and Markdown incident triage artifacts.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
ACCOUNT_ID_RE = re.compile(r"\b\d{12}\b")
ADMIN_POLICY_SUFFIXES = (":policy/AdministratorAccess", ":policy/PowerUserAccess")


def redact_text(value: str) -> str:
    """Replace any 12-digit AWS account ID with a safe placeholder."""
    return ACCOUNT_ID_RE.sub("REDACTED_ACCOUNT_ID", value)


def _caller_label(event: dict[str, Any]) -> str:
    identity = event.get("userIdentity") or {}
    arn = identity.get("arn") or identity.get("userName") or identity.get("type") or "unknown"
    return redact_text(str(arn))


def triage_records(records: list[dict[str, Any]], source_name: str = "cloudtrail-log") -> dict[str, Any]:
    """Evaluate CloudTrail event records and return ranked incident alerts."""
    alerts: list[dict[str, Any]] = []

    for event in records:
        event_name = event.get("eventName", "")
        event_source = event.get("eventSource", "")
        event_time = event.get("eventTime", "unknown")
        region = event.get("awsRegion", "unknown")
        source_ip = event.get("sourceIPAddress", "unknown")
        params = event.get("requestParameters") or {}
        identity = event.get("userIdentity") or {}
        caller = _caller_label(event)

        # 1. Defense evasion: CloudTrail logging stopped or trail deleted
        if event_source == "cloudtrail.amazonaws.com" and event_name in ("StopLogging", "DeleteTrail"):
            trail = params.get("name", "unknown-trail")
            alerts.append(
                {
                    "rule_id": "IR-LOG-TAMPER",
                    "severity": "CRITICAL",
                    "mapping": "MITRE T1562.008 / CIS AWS 3.1",
                    "event_time": event_time,
                    "region": region,
                    "event_name": event_name,
                    "caller": caller,
                    "source_ip": source_ip,
                    "summary": f"Caller '{caller}' invoked {event_name} on trail '{trail}'.",
                    "containment": (
                        "Re-enable CloudTrail immediately, revoke caller sessions/keys, "
                        "and preserve remaining S3/CloudWatch logs."
                    ),
                }
            )

        # 2. Privilege escalation: AdministratorAccess or PowerUserAccess attached
        if event_source == "iam.amazonaws.com" and event_name in ("AttachUserPolicy", "AttachRolePolicy"):
            policy_arn = str(params.get("policyArn", ""))
            if any(policy_arn.endswith(suffix) for suffix in ADMIN_POLICY_SUFFIXES):
                target = params.get("userName") or params.get("roleName") or "unknown-principal"
                alerts.append(
                    {
                        "rule_id": "IR-PRIV-ESC",
                        "severity": "CRITICAL",
                        "mapping": "MITRE T1098.003 / CIS AWS 1.16",
                        "event_time": event_time,
                        "region": region,
                        "event_name": event_name,
                        "caller": caller,
                        "source_ip": source_ip,
                        "summary": (
                            f"Caller '{caller}' attached high-privilege policy "
                            f"'{redact_text(policy_arn)}' to '{target}'."
                        ),
                        "containment": (
                            f"Detach '{redact_text(policy_arn)}' from '{target}', apply an "
                            "explicit deny-all quarantine policy if unauthorized, and audit actions."
                        ),
                    }
                )

        # 3. Persistence: IAM access key created
        if event_source == "iam.amazonaws.com" and event_name == "CreateAccessKey":
            target_user = params.get("userName") or identity.get("userName") or "unknown-user"
            caller_user = identity.get("userName", "")
            cross_user = bool(caller_user and target_user != caller_user)
            detail = "for another user" if cross_user else "for self or unspecified target"
            alerts.append(
                {
                    "rule_id": "IR-PERSIST-KEY",
                    "severity": "HIGH",
                    "mapping": "MITRE T1098.001 / CIS AWS 1.14",
                    "event_time": event_time,
                    "region": region,
                    "event_name": event_name,
                    "caller": caller,
                    "source_ip": source_ip,
                    "summary": f"Caller '{caller}' created an IAM access key {detail} ('{target_user}').",
                    "containment": (
                        f"Verify change ticket for '{target_user}'; if unauthorized, deactivate "
                        "and delete the newly issued access key immediately."
                    ),
                }
            )

        # 4. Storage exposure: S3 Block Public Access removed or weakened
        if event_source == "s3.amazonaws.com" and event_name in (
            "DeleteBucketPublicAccessBlock",
            "PutBucketPublicAccessBlock",
        ):
            bucket = params.get("bucketName", "unknown-bucket")
            weakened = event_name == "DeleteBucketPublicAccessBlock"
            if event_name == "PutBucketPublicAccessBlock":
                cfg = params.get("PublicAccessBlockConfiguration") or {}
                flags = (
                    cfg.get("BlockPublicAcls", True),
                    cfg.get("IgnorePublicAcls", True),
                    cfg.get("BlockPublicPolicy", True),
                    cfg.get("RestrictPublicBuckets", True),
                )
                weakened = any(flag is False for flag in flags)

            if weakened:
                alerts.append(
                    {
                        "rule_id": "IR-STORAGE-EXPOSURE",
                        "severity": "HIGH",
                        "mapping": "MITRE T1530 / CIS AWS 2.1.4",
                        "event_time": event_time,
                        "region": region,
                        "event_name": event_name,
                        "caller": caller,
                        "source_ip": source_ip,
                        "summary": f"Caller '{caller}' weakened or removed S3 Public Access Block on '{bucket}'.",
                        "containment": (
                            f"Restore all four Public Access Block flags on '{bucket}', review "
                            "bucket policy/ACLs, and inspect S3 server access logs for downloads."
                        ),
                    }
                )

        # 5. Root account API usage
        if identity.get("type") == "Root":
            alerts.append(
                {
                    "rule_id": "IR-ROOT-ACTIVITY",
                    "severity": "MEDIUM",
                    "mapping": "CIS AWS 1.7 / SOC 2 CC6.1",
                    "event_time": event_time,
                    "region": region,
                    "event_name": event_name,
                    "caller": caller,
                    "source_ip": source_ip,
                    "summary": f"AWS Root account invoked '{event_name}' from {source_ip}.",
                    "containment": (
                        "Confirm break-glass authorization with security leadership; if "
                        "unplanned, rotate root credentials and verify hardware MFA."
                    ),
                }
            )

    alerts.sort(key=lambda a: (SEVERITY_ORDER[a["severity"]], a["event_time"]))
    for idx, item in enumerate(alerts, start=1):
        item["alert_id"] = f"CT-{idx:03d}"

    counts = {lvl: 0 for lvl in SEVERITY_ORDER}
    for item in alerts:
        counts[item["severity"]] += 1

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source_name,
        "summary": {
            "events_evaluated": len(records),
            "total_alerts": len(alerts),
            "by_severity": counts,
        },
        "alerts": alerts,
    }


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render an incident triage report in Markdown."""
    s = report["summary"]
    lines = [
        "# AWS CloudTrail Incident Triage Report",
        "",
        f"- **Generated (UTC):** `{report['generated_at']}`",
        f"- **Source:** `{report['source']}`",
        f"- **Events evaluated:** {s['events_evaluated']}",
        f"- **Total alerts:** {s['total_alerts']} "
        f"(CRITICAL: {s['by_severity']['CRITICAL']}, HIGH: {s['by_severity']['HIGH']}, "
        f"MEDIUM: {s['by_severity']['MEDIUM']}, LOW: {s['by_severity']['LOW']})",
        "",
        "## Prioritized Alerts",
        "",
    ]
    if not report["alerts"]:
        lines.append("No suspicious CloudTrail events detected.")
    else:
        lines.extend(
            [
                "| ID | Severity | Rule | Time (UTC) | Event | Summary |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for a in report["alerts"]:
            lines.append(
                f"| {a['alert_id']} | {a['severity']} | `{a['rule_id']}` | "
                f"`{a['event_time']}` | `{a['event_name']}` | {a['summary']} |"
            )
        lines.extend(["", "## Immediate Containment Actions", ""])
        for a in report["alerts"]:
            lines.append(
                f"- **{a['alert_id']} ({a['severity']}, {a['mapping']}):** {a['containment']}"
            )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Triage AWS CloudTrail JSON logs for high-risk security events."
    )
    parser.add_argument(
        "--input",
        default="fixtures/sample_cloudtrail_events.json",
        help="Path to CloudTrail JSON file containing a 'Records' list.",
    )
    parser.add_argument(
        "--out-prefix",
        default="evidence/sample_triage",
        help="Output path prefix for JSON and Markdown triage artifacts.",
    )
    args = parser.parse_args()

    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    records = payload.get("Records", [])
    report = triage_records(records, source_name=args.input)

    out_prefix = Path(args.out_prefix)
    out_prefix.parent.mkdir(parents=True, exist_ok=True)

    json_path = Path(f"{out_prefix}_report.json")
    md_path = Path(f"{out_prefix}_summary.md")
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_summary(report), encoding="utf-8")

    s = report["summary"]
    print(
        f"Triage complete ({s['events_evaluated']} events): {s['total_alerts']} alerts "
        f"[CRITICAL={s['by_severity']['CRITICAL']}, HIGH={s['by_severity']['HIGH']}, "
        f"MEDIUM={s['by_severity']['MEDIUM']}]"
    )
    print(f"Artifacts written: {json_path}, {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())