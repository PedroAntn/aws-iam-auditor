# aws-iam-auditor

> A read-only Python tool that scans an AWS account for common IAM misconfigurations — the kind that lead to real-world breaches.

[![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![AWS](https://img.shields.io/badge/AWS-232F3E?style=flat&logo=amazonaws&logoColor=white)](https://aws.amazon.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)

---

## Why this matters

Identity and Access Management (IAM) misconfiguration is consistently one of the
**leading causes of cloud security incidents**. Over-privileged accounts, missing
multi-factor authentication, and forgotten access keys give attackers an easy path
into an environment.

This tool automates the first line of defense: continuously checking an AWS account
against well-known IAM hygiene rules, so problems surface *before* an attacker finds them.

## What it checks

| Check | Risk if ignored |
|---|---|
| **Users without MFA** | A stolen or phished password is enough to take over the account |
| **Stale access keys** (older than 90 days) | Long-lived credentials are more likely to leak and be abused |
| **Unused access keys** | Dead credentials expand the attack surface for no benefit |
| **Direct `AdministratorAccess`** | Violates least privilege — one compromised user owns everything |

> **The tool is strictly read-only.** It only *reads* IAM metadata and reports findings.
> It never creates, modifies, or deletes anything in your account.

## Installation

```bash
git clone https://github.com/PedroAntn/aws-iam-auditor.git
cd aws-iam-auditor
pip install -r requirements.txt
```

## Configure AWS credentials

The tool uses your existing AWS credentials. The safest setup is an IAM user (or role)
with **read-only** access — the AWS-managed `SecurityAudit` or `ReadOnlyAccess` policy
is ideal.

```bash
aws configure
```

## Usage

Run a basic audit:

```bash
python iam_auditor.py
```

Use a specific AWS profile and a stricter key-age threshold:

```bash
python iam_auditor.py --profile production --max-key-age 60
```

Save a full machine-readable report as JSON:

```bash
python iam_auditor.py --json report.json
```

## Example output

```
============================================================
  AWS IAM SECURITY AUDIT REPORT
============================================================
  Scanned at: 2026-05-27T14:30:00+00:00
  Users scanned: 4
  Users with findings: 3
  Total findings: 4
============================================================

  [!] deploy-bot
        - No MFA device enabled.
        - Access key AKIA... is 214 days old (threshold: 90) — rotate it.

  [!] admin-jane
        - Has AdministratorAccess attached directly (violates least privilege).

  [!] legacy-service
        - Access key AKIA... has NEVER been used — consider deleting it.

  [OK] ci-runner — no issues found.
```

A sample JSON report is included in [`sample_report.json`](sample_report.json).

## How it works

The tool uses **boto3** (the official AWS SDK for Python) to call read-only IAM APIs:

- `list_users` — enumerate every IAM user (with pagination for large accounts)
- `list_mfa_devices` — confirm MFA is configured
- `list_access_keys` + `get_access_key_last_used` — find old and unused keys
- `list_attached_user_policies` — detect direct administrator access

Each finding maps to a concrete, well-documented security best practice.

## Roadmap

- [ ] Check password policy strength
- [ ] Detect inline policies with wildcard (`*`) permissions
- [ ] Export findings as HTML
- [ ] Map each finding to the relevant CIS AWS Benchmark control

## License

MIT — free to use, learn from, and build on.

---

<sub>Built as part of my journey into cloud security. Feedback and contributions welcome.</sub>
