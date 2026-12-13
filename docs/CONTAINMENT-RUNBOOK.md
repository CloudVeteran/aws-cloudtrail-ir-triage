# AWS Cloud Incident Containment Runbook

## Scope

Rapid triage, containment, and post-incident follow-up for high-severity AWS CloudTrail alerts covering logging tampering, IAM privilege escalation, access key persistence, S3 public exposure, and root account activity.

## Phase 1: Triage (First 15 Minutes)

1. Run `python triage_cloudtrail.py --input <cloudtrail.json>` to generate a ranked alert timeline.
2. Confirm whether the calling ARN, source IP, and timestamp match an approved change ticket or break-glass event.
3. Preserve raw CloudTrail JSON, S3 server access logs, and VPC Flow Logs in a write-restricted evidence bucket before modifying affected resources.

## Phase 2: Containment by Alert Type

- **IR-LOG-TAMPER (`StopLogging` / `DeleteTrail`, CRITICAL):**
  1. Re-enable CloudTrail logging immediately (`aws cloudtrail start-logging --name <trail>`).
  2. Quarantine the calling principal by attaching an explicit deny-all inline policy and revoking active sessions.
  3. Check CloudTrail event history for any API calls made during the logging gap.

- **IR-PRIV-ESC (`AttachUserPolicy` / `AttachRolePolicy` with Admin/PowerUser, CRITICAL):**
  1. Detach the unauthorized high-privilege policy from the target user or role.
  2. Quarantine both the caller and the escalated target principal until scope is confirmed.
  3. Enumerate newly created IAM users, roles, trust policies, or access keys created after the escalation timestamp.

- **IR-PERSIST-KEY (`CreateAccessKey`, HIGH):**
  1. Deactivate (`Inactive`) the unauthorized access key immediately to stop live use without destroying metadata.
  2. Review `get-access-key-last-used` and CloudTrail events by that key ID, then delete the key after evidence capture.

- **IR-STORAGE-EXPOSURE (`DeleteBucketPublicAccessBlock` / weakened block, HIGH):**
  1. Restore all four S3 Public Access Block settings (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets` = `true`).
  2. Inspect bucket policy and ACLs for wildcard principals (`"Principal": "*"`) and remove unauthorized grants.
  3. Check S3 server access logs for `GetObject` or `ListBucket` requests during the exposure window.

- **IR-ROOT-ACTIVITY (`userIdentity.type == Root`, MEDIUM):**
  1. Verify break-glass authorization with security leadership immediately.
  2. If unplanned, rotate the root password, confirm hardware MFA status, and verify zero root access keys exist.

## Phase 3: Post-Incident Follow-Up

1. Document root cause, timeline, blast radius, and closed findings in the incident ticket and GRC evidence repository.
2. Convert the root cause into a preventive guardrail (Terraform module validation, Checkov/CI gate, or IAM SCP/permission boundary).
3. Update detection rules and unit tests (`tests/test_triage_cloudtrail.py`) to prevent regression.