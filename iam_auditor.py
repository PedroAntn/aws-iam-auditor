#!/usr/bin/env python3
"""
aws-iam-auditor
===============
A lightweight security auditing tool that scans an AWS account's IAM
configuration and flags common misconfigurations that lead to breaches.

It checks for:
  1. IAM users without MFA enabled
  2. Access keys older than a configurable threshold (default: 90 days)
  3. Users with full administrator privileges (over-privileged accounts)
  4. Access keys that have never been used (or are inactive)

The tool is READ-ONLY. It never modifies your account — it only reads
IAM metadata and reports findings.

Author: Pedro Antonio Rodrigues de Oliveira
"""

import argparse
import json
import sys
from datetime import datetime, timezone

# boto3 is the official AWS SDK for Python. It lets us talk to AWS APIs.
# If you don't have it: pip install boto3
try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
except ImportError:
    print("[!] boto3 is not installed. Run: pip install boto3")
    sys.exit(1)


# How old (in days) an access key can be before we flag it as "stale".
# Security best practice is to rotate keys regularly.
DEFAULT_MAX_KEY_AGE_DAYS = 90


def days_since(timestamp):
    """Return how many days ago a datetime occurred (from now, in UTC)."""
    now = datetime.now(timezone.utc)
    return (now - timestamp).days


def check_mfa(iam, username):
    """
    Check whether a user has at least one MFA device attached.
    No MFA = a stolen password is enough to take over the account.
    """
    mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]
    return len(mfa_devices) > 0


def check_access_keys(iam, username, max_age_days):
    """
    Inspect every access key belonging to a user and flag:
      - keys older than max_age_days (should be rotated)
      - keys that have never been used (dead credentials = risk)
    Returns a list of finding strings.
    """
    findings = []
    keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]

    for key in keys:
        key_id = key["AccessKeyId"]
        created = key["CreateDate"]
        age = days_since(created)

        # Flag old keys
        if age > max_age_days:
            findings.append(
                f"Access key {key_id} is {age} days old "
                f"(threshold: {max_age_days}) — rotate it."
            )

        # Check when the key was last used
        last_used_info = iam.get_access_key_last_used(AccessKeyId=key_id)
        last_used = last_used_info["AccessKeyLastUsed"].get("LastUsedDate")

        if last_used is None:
            findings.append(
                f"Access key {key_id} has NEVER been used — "
                f"consider deleting it."
            )

    return findings


def check_admin_privileges(iam, username):
    """
    Detect whether a user has the AWS-managed AdministratorAccess policy
    attached directly. Full admin on a normal user account violates the
    principle of least privilege.
    """
    attached = iam.list_attached_user_policies(UserName=username)
    for policy in attached["AttachedPolicies"]:
        if policy["PolicyName"] == "AdministratorAccess":
            return True
    return False


def audit_account(max_age_days, profile=None):
    """
    Run the full audit across all IAM users in the account.
    Returns a structured dictionary of results.
    """
    # A "session" represents your AWS credentials/configuration.
    # If you pass a named profile (from ~/.aws/credentials), we use it.
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    iam = session.client("iam")

    report = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "users": [],
        "summary": {"total_users": 0, "users_with_findings": 0, "total_findings": 0},
    }

    # Paginators handle accounts with many users automatically.
    paginator = iam.get_paginator("list_users")

    for page in paginator.paginate():
        for user in page["Users"]:
            username = user["UserName"]
            user_findings = []

            # 1. MFA check
            if not check_mfa(iam, username):
                user_findings.append("No MFA device enabled.")

            # 2. Admin privilege check
            if check_admin_privileges(iam, username):
                user_findings.append(
                    "Has AdministratorAccess attached directly "
                    "(violates least privilege)."
                )

            # 3. Access key checks
            user_findings.extend(check_access_keys(iam, username, max_age_days))

            report["users"].append(
                {"username": username, "findings": user_findings}
            )

            report["summary"]["total_users"] += 1
            if user_findings:
                report["summary"]["users_with_findings"] += 1
                report["summary"]["total_findings"] += len(user_findings)

    return report


def print_report(report):
    """Print a human-readable summary to the terminal."""
    print("\n" + "=" * 60)
    print("  AWS IAM SECURITY AUDIT REPORT")
    print("=" * 60)
    print(f"  Scanned at: {report['scanned_at']}")
    print(f"  Users scanned: {report['summary']['total_users']}")
    print(f"  Users with findings: {report['summary']['users_with_findings']}")
    print(f"  Total findings: {report['summary']['total_findings']}")
    print("=" * 60 + "\n")

    for user in report["users"]:
        if user["findings"]:
            print(f"  [!] {user['username']}")
            for finding in user["findings"]:
                print(f"        - {finding}")
            print()
        else:
            print(f"  [OK] {user['username']} — no issues found.")

    print()


def main():
    parser = argparse.ArgumentParser(
        description="Audit AWS IAM for common security misconfigurations."
    )
    parser.add_argument(
        "--max-key-age",
        type=int,
        default=DEFAULT_MAX_KEY_AGE_DAYS,
        help="Flag access keys older than this many days (default: 90).",
    )
    parser.add_argument(
        "--profile",
        type=str,
        default=None,
        help="Named AWS profile to use (from ~/.aws/credentials).",
    )
    parser.add_argument(
        "--json",
        type=str,
        default=None,
        metavar="FILE",
        help="Save the full report as JSON to the given file.",
    )
    args = parser.parse_args()

    try:
        report = audit_account(args.max_key_age, args.profile)
    except NoCredentialsError:
        print("[!] No AWS credentials found. Configure them with: aws configure")
        sys.exit(1)
    except ClientError as e:
        print(f"[!] AWS API error: {e}")
        sys.exit(1)

    print_report(report)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Full report saved to {args.json}\n")


if __name__ == "__main__":
    main()
