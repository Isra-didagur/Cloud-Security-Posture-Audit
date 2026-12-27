# Cloud Security Posture Audit & CIS Remediation (AWS CSPM)

A hands-on Cloud Security Posture Management (CSPM) lab using a custom Python scanner (`cspm_audit.py`) to audit AWS S3, IAM, and EC2 Security Groups against **CIS AWS Foundations Benchmark** controls, quantify compliance posture, remediate misconfigurations, and verify a **100% pass rate**. Built and tested locally using the **Floci AWS Emulator**, **Python**, and **AWS CLI**.

## Objectives
1. Build an automated Python CSPM scanner evaluating live S3, IAM, and EC2 configurations against CIS-style controls.
2. Run a baseline **Before** audit to detect misconfigurations and calculate an initial compliance score.
3. Remediate every failed finding using AWS CLI.
4. Re-scan the environment to verify **100.0% compliance** and export JSON audit reports.

## Before vs. After Compliance Score

| Metric | Before Audit | After Remediation |
| :--- | :--- | :--- |
| **Controls Passed** | `7 / 9` | `9 / 9` |
| **Compliance Score** | **77.8%** | **100.0%** |
| **Report Artifact** | `reports/audit-before.json` | `reports/audit-after.json` |

### Findings & Remediation Summary

| Control ID | Check | Resource | Before | After |
| :--- | :--- | :--- | :--- | :--- |
| **CIS-2.1.5** | S3 Block Public Access enabled | `corp-confidential-data-lab` | `PASS` | `PASS` |
| **CIS-2.1.1** | S3 Default Encryption (SSE-S3) | `corp-confidential-data-lab` | `PASS` | `PASS` |
| **CIS-2.1.3** | S3 Versioning enabled | `corp-confidential-data-lab` | `PASS` | `PASS` |
| **CIS-2.1.5** | S3 Block Public Access enabled | `corp-staging-insecure` | `PASS` | `PASS` |
| **CIS-2.1.1** | S3 Default Encryption (SSE-S3) | `corp-staging-insecure` | `PASS` | `PASS` |
| **CIS-2.1.3** | S3 Versioning enabled | `corp-staging-insecure` | **`FAIL`** (Versioning disabled) | `PASS` (Enabled) |
| **CIS-1.16** | No wildcard (`*` or `s3:*`) IAM policies | `dev-intern-alex` | `PASS` | `PASS` |
| **CIS-1.16** | No wildcard (`*` or `s3:*`) IAM policies | `reporting-svc-bot` | `PASS` | `PASS` |
| **CIS-5.2** | No unrestricted SSH (`0.0.0.0/0:22`) | `sg-9f9d8b23bd5de7e54` | **`FAIL`** (Open to `0.0.0.0/0`) | `PASS` (Restricted to `10.0.0.0/24`) |

## Project Structure

```text
cloud-security-posture-audit/
├── README.md
├── cspm_audit.py
├── reports/
│   ├── audit-before.json
│   └── audit-after.json
└── screenshots/
    ├── 01-before-cspm-scan.png
    ├── 02-remediation-applied.png
    └── 03-after-cspm-scan.png
```

## Lab Walkthrough & Key Commands

### 1. Run Baseline ("Before") CSPM Scan
```cmd
python cspm_audit.py before
```
Output: **7/9 (77.8%)** — saved to `reports/audit-before.json`.

### 2. Remediate Failed Findings
```cmd
aws --endpoint-url http://localhost:4566 s3api put-bucket-versioning --bucket corp-staging-insecure --versioning-configuration Status=Enabled
aws --endpoint-url http://localhost:4566 ec2 revoke-security-group-ingress --group-id sg-9f9d8b23bd5de7e54 --protocol tcp --port 22 --cidr 0.0.0.0/0
aws --endpoint-url http://localhost:4566 ec2 authorize-security-group-ingress --group-id sg-9f9d8b23bd5de7e54 --protocol tcp --port 22 --cidr 10.0.0.0/24
```

### 3. Re-Scan & Verify ("After")
```cmd
python cspm_audit.py after
```
Output: **9/9 (100.0%)** — saved to `reports/audit-after.json`.

## Evidence & Screenshots

### Before: Baseline CSPM Scan (77.8%)
![Before CSPM Scan](screenshots/01-before-cspm-scan.png)

### Remediation Applied
![Remediation Applied](screenshots/02-remediation-applied.png)

### After: Verified 100% Compliance
![After CSPM Scan](screenshots/03-after-cspm-scan.png)