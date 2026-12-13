# AWS CloudTrail Incident Triage Report

- **Generated (UTC):** `2026-12-13T13:22:53.105360+00:00`
- **Source:** `fixtures/sample_cloudtrail_events.json`
- **Events evaluated:** 7
- **Total alerts:** 5 (CRITICAL: 2, HIGH: 2, MEDIUM: 1, LOW: 0)

## Prioritized Alerts

| ID | Severity | Rule | Time (UTC) | Event | Summary |
| --- | --- | --- | --- | --- | --- |
| CT-001 | CRITICAL | `IR-PRIV-ESC` | `2026-12-13T12:12:00Z` | `AttachUserPolicy` | Caller 'arn:aws:iam::REDACTED_ACCOUNT_ID:user/ci-builder' attached high-privilege policy 'arn:aws:iam::aws:policy/AdministratorAccess' to 'backup-service'. |
| CT-002 | CRITICAL | `IR-LOG-TAMPER` | `2026-12-13T12:16:00Z` | `StopLogging` | Caller 'arn:aws:iam::REDACTED_ACCOUNT_ID:user/backup-service' invoked StopLogging on trail 'org-security-trail'. |
| CT-003 | HIGH | `IR-PERSIST-KEY` | `2026-12-13T12:10:00Z` | `CreateAccessKey` | Caller 'arn:aws:iam::REDACTED_ACCOUNT_ID:user/ci-builder' created an IAM access key for another user ('backup-service'). |
| CT-004 | HIGH | `IR-STORAGE-EXPOSURE` | `2026-12-13T12:14:00Z` | `DeleteBucketPublicAccessBlock` | Caller 'arn:aws:iam::REDACTED_ACCOUNT_ID:user/backup-service' weakened or removed S3 Public Access Block on 'customer-exports-demo'. |
| CT-005 | MEDIUM | `IR-ROOT-ACTIVITY` | `2026-12-13T12:20:00Z` | `ConsoleLogin` | AWS Root account invoked 'ConsoleLogin' from 198.51.100.99. |

## Immediate Containment Actions

- **CT-001 (CRITICAL, MITRE T1098.003 / CIS AWS 1.16):** Detach 'arn:aws:iam::aws:policy/AdministratorAccess' from 'backup-service', apply an explicit deny-all quarantine policy if unauthorized, and audit actions.
- **CT-002 (CRITICAL, MITRE T1562.008 / CIS AWS 3.1):** Re-enable CloudTrail immediately, revoke caller sessions/keys, and preserve remaining S3/CloudWatch logs.
- **CT-003 (HIGH, MITRE T1098.001 / CIS AWS 1.14):** Verify change ticket for 'backup-service'; if unauthorized, deactivate and delete the newly issued access key immediately.
- **CT-004 (HIGH, MITRE T1530 / CIS AWS 2.1.4):** Restore all four Public Access Block flags on 'customer-exports-demo', review bucket policy/ACLs, and inspect S3 server access logs for downloads.
- **CT-005 (MEDIUM, CIS AWS 1.7 / SOC 2 CC6.1):** Confirm break-glass authorization with security leadership; if unplanned, rotate root credentials and verify hardware MFA.
