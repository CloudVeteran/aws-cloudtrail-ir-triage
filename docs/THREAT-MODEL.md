# 1-Page STRIDE Threat Model: AWS Workload API & S3 Storage

## System Scope

Internal cloud application reading and writing sensitive objects in an AWS S3 bucket behind a VPC security group, managed via Terraform and CI/CD pipelines, with telemetry recorded by AWS CloudTrail and S3 server access logging.

## Trust Boundaries

1. **Developer / CI pipeline -> AWS Control Plane:** Authenticated via short-lived OIDC or scoped IAM role (never static long-lived admin keys).
2. **Approved Internal CIDR -> Application Security Group:** HTTPS (TCP 443) only; no `0.0.0.0/0` ingress.
3. **Application -> S3 Data Bucket:** TLS-only (`aws:SecureTransport: true`) with least-privilege IAM permissions.

## STRIDE Risk Matrix

| STRIDE Category | Threat Scenario | Risk | Preventive & Detective Controls |
| --- | --- | --- | --- |
| **Spoofing** | Stolen static IAM access key or leaked API token in source code | High | Eliminate static keys with OIDC/Secrets Manager; enforce Gitleaks in CI; alert on `IR-PERSIST-KEY` |
| **Tampering** | Unauthorized Terraform or console change opens S3 bucket or security group to `0.0.0.0/0` | High | Reusable Terraform guardrail module with plan-time CIDR validation; Checkov CI gate; alert on `IR-STORAGE-EXPOSURE` |
| **Repudiation** | Attacker stops CloudTrail logging (`StopLogging`) to hide API actions | Critical | Dedicated append-only log bucket with S3 versioning; alert immediately on `IR-LOG-TAMPER` |
| **Information Disclosure** | Public S3 bucket exposure or unencrypted HTTP traffic | High | S3 Public Access Block (all 4 flags), SSE-S3/KMS encryption at rest, TLS-only bucket policy |
| **Denial of Service** | Over-permissive network rules or runaway object/multipart storage growth | Medium | Scoped TCP 443 ingress/egress security groups; S3 lifecycle rules expiring old versions and aborting incomplete multipart uploads |
| **Elevation of Privilege** | Over-privileged IAM role or wildcard policy (`Action: *`, `Resource: *`) | Critical | Least-privilege scoped IAM policies; Prowler/Checkov CI scans; periodic `audit_iam.py` review; alert on `IR-PRIV-ESC` |