#!/usr/bin/env python3
"""Read-only AWS IAM Security Auditor built with Boto3."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, PartialCredentialsError

DEFAULT_MAX_KEY_AGE_DAYS = 90
HIGH_PRIVILEGE_POLICIES = {"AdministratorAccess", "PowerUserAccess"}


def days_since(dt: datetime) -> int:
    return (datetime.now(timezone.utc) - dt).days


def mask_key_id(key_id: str, anonymize: bool) -> str:
    if anonymize or len(key_id) < 8:
        return "AKIA****REDACTED"
    return f"{key_id[:4]}****{key_id[-4:]}"


def audit_account_summary(iam: Any) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    summary: dict[str, Any] = {
        "root_mfa_enabled": None,
        "root_access_keys_present": None,
        "iam_users_count": None,
        "error": None,
    }

    try:
        data = iam.get_account_summary().get("SummaryMap", {})
        root_mfa = bool(data.get("AccountMFAEnabled", 0))
        root_keys = bool(data.get("AccountAccessKeysPresent", 0))

        summary["root_mfa_enabled"] = root_mfa
        summary["root_access_keys_present"] = root_keys
        summary["iam_users_count"] = data.get("Users", 0)

        if not root_mfa:
            findings.append({
                "severity": "HIGH",
                "message": "Root account does not have MFA enabled.",
            })
        if root_keys:
            findings.append({
                "severity": "HIGH",
                "message": "Root account has active access keys. Delete them immediately.",
            })
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        summary["error"] = code
        findings.append({
            "severity": "INFO",
            "message": f"Skipped account summary check ({code}).",
        })

    return {"summary": summary, "findings": findings}


def has_console_password(iam: Any, username: str) -> tuple[bool | None, str | None]:
    try:
        iam.get_login_profile(UserName=username)
        return True, None
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NoSuchEntity":
            return False, None
        return None, code


def audit_single_user(
    iam: Any,
    user_obj: dict[str, Any],
    display_name: str,
    max_key_age_days: int,
    anonymize: bool,
) -> dict[str, Any]:
    username = user_obj["UserName"]
    findings: list[dict[str, str]] = []
    errors: list[str] = []

    console_access, err = has_console_password(iam, username)
    if err:
        errors.append(f"get_login_profile:{err}")

    mfa_enabled: bool | None = None
    try:
        mfa_devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
        mfa_enabled = len(mfa_devices) > 0
        if console_access is True and not mfa_enabled:
            findings.append({
                "severity": "HIGH",
                "message": "Console user does not have MFA enabled.",
            })
        elif console_access is False and not mfa_enabled:
            findings.append({
                "severity": "INFO",
                "message": "Programmatic-only user has no MFA configured.",
            })
    except ClientError as exc:
        errors.append(f"list_mfa_devices:{exc.response['Error']['Code']}")

    audited_keys: list[dict[str, Any]] = []
    try:
        keys = iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
        for key in keys:
            key_id = key["AccessKeyId"]
            status = key["Status"]
            age_days = days_since(key["CreateDate"])
            last_used_days: int | None = None
            last_used_service: str | None = None

            try:
                usage = iam.get_access_key_last_used(AccessKeyId=key_id).get(
                    "AccessKeyLastUsed", {}
                )
                last_used_date = usage.get("LastUsedDate")
                last_used_service = usage.get("ServiceName")
                if last_used_date:
                    last_used_days = days_since(last_used_date)
            except ClientError as exc:
                errors.append(f"get_access_key_last_used:{exc.response['Error']['Code']}")

            masked = mask_key_id(key_id, anonymize)
            audited_keys.append({
                "access_key_id": masked,
                "status": status,
                "age_days": age_days,
                "last_used_days_ago": last_used_days,
                "last_used_service": last_used_service,
            })

            if status == "Active":
                if age_days >= max_key_age_days:
                    findings.append({
                        "severity": "MEDIUM",
                        "message": (
                            f"Active access key {masked} is {age_days} days old "
                            f"(threshold: {max_key_age_days}d). Rotate it."
                        ),
                    })
                if last_used_days is None:
                    findings.append({
                        "severity": "MEDIUM",
                        "message": f"Active access key {masked} has never been used.",
                    })
                elif last_used_days >= max_key_age_days:
                    findings.append({
                        "severity": "MEDIUM",
                        "message": (
                            f"Active access key {masked} has not been used for "
                            f"{last_used_days} days. Consider disabling/deleting it."
                        ),
                    })
    except ClientError as exc:
        errors.append(f"list_access_keys:{exc.response['Error']['Code']}")

    attached_policies: list[str] = []
    try:
        attached = iam.list_attached_user_policies(UserName=username).get(
            "AttachedPolicies", []
        )
        attached_policies = [p["PolicyName"] for p in attached]
        for policy_name in attached_policies:
            if policy_name in HIGH_PRIVILEGE_POLICIES:
                findings.append({
                    "severity": "HIGH",
                    "message": (
                        f"High-privilege policy '{policy_name}' is directly attached "
                        "to the user. Review for least privilege."
                    ),
                })
        if attached_policies:
            findings.append({
                "severity": "LOW",
                "message": (
                    f"{len(attached_policies)} managed policy(ies) attached directly. "
                    "Prefer assigning permissions via IAM Groups."
                ),
            })
    except ClientError as exc:
        errors.append(f"list_attached_user_policies:{exc.response['Error']['Code']}")

    inline_policies: list[str] = []
    try:
        inline_policies = iam.list_user_policies(UserName=username).get("PolicyNames", [])
        if inline_policies:
            findings.append({
                "severity": "MEDIUM",
                "message": (
                    f"User has {len(inline_policies)} inline policy(ies). "
                    "Prefer customer-managed policies attached to IAM Groups."
                ),
            })
    except ClientError as exc:
        errors.append(f"list_user_policies:{exc.response['Error']['Code']}")

    groups: list[str] = []
    try:
        raw_groups = iam.list_groups_for_user(UserName=username).get("Groups", [])
        if anonymize:
            groups = [f"group-{idx:02d}" for idx in range(1, len(raw_groups) + 1)]
        else:
            groups = [g["GroupName"] for g in raw_groups]
    except ClientError as exc:
        errors.append(f"list_groups_for_user:{exc.response['Error']['Code']}")

    return {
        "user": display_name,
        "console_access": console_access,
        "mfa_enabled": mfa_enabled,
        "groups": groups,
        "attached_policies": attached_policies,
        "inline_policies_count": len(inline_policies),
        "access_keys": audited_keys,
        "findings": findings,
        "errors": errors,
    }


def print_report(report: dict[str, Any]) -> None:
    print("=" * 52)
    print(" AWS IAM Security Auditor (Read-Only)")
    print(f" Timestamp (UTC): {report['timestamp_utc']}")
    print(f" Caller ARN:      {report['caller_arn_sanitized']}")
    print(f" Key Age Limit:   {report['max_key_age_days']} days")
    print("=" * 52)

    acc = report["account_summary"]
    print("\n[Account Summary]")
    if acc["error"]:
        print(f"  Unable to read account summary: {acc['error']}")
    else:
        print(f"  Root MFA Enabled:         {acc['root_mfa_enabled']}")
        print(f"  Root Access Keys Present: {acc['root_access_keys_present']}")
        print(f"  Total IAM Users:          {acc['iam_users_count']}")

    for item in report["account_findings"]:
        print(f"  [{item['severity']}] {item['message']}")

    print("\n[IAM Users]")
    if not report["users"]:
        print("  No IAM users audited.")

    for user in report["users"]:
        print(f"\n  - User: {user['user']}")
        print(
            f"    Console: {user['console_access']} | "
            f"MFA: {user['mfa_enabled']} | "
            f"Groups: {len(user['groups'])}"
        )
        print(f"    Access Keys: {len(user['access_keys'])}")
        for key in user["access_keys"]:
            last_used = (
                "never"
                if key["last_used_days_ago"] is None
                else f"{key['last_used_days_ago']}d ago ({key['last_used_service']})"
            )
            print(
                f"      * {key['access_key_id']} | {key['status']} | "
                f"age: {key['age_days']}d | last used: {last_used}"
            )
        if user["attached_policies"]:
            print(f"    Direct Policies: {', '.join(user['attached_policies'])}")
        if user["findings"]:
            for f in user["findings"]:
                print(f"    [{f['severity']}] {f['message']}")
        else:
            print("    [OK] No findings for this user.")
        if user["errors"]:
            print(f"    Permission warnings: {', '.join(user['errors'])}")

    totals = report["finding_totals"]
    print("\n" + "-" * 52)
    print(
        f"Findings -> HIGH: {totals['HIGH']} | MEDIUM: {totals['MEDIUM']} | "
        f"LOW: {totals['LOW']} | INFO: {totals['INFO']}"
    )
    print("-" * 52)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only AWS IAM Security Auditor (MFA, keys, least privilege)."
    )
    parser.add_argument(
        "--max-key-age",
        type=int,
        default=DEFAULT_MAX_KEY_AGE_DAYS,
        help=f"Access key age threshold in days (default: {DEFAULT_MAX_KEY_AGE_DAYS}).",
    )
    parser.add_argument(
        "--anonymize",
        action="store_true",
        help="Replace IAM usernames, group names, and key fragments with placeholders.",
    )
    parser.add_argument(
        "--save-report",
        action="store_true",
        help="Save JSON output to 01-iam-security-auditor/report.local.json (gitignored).",
    )
    args = parser.parse_args()

    try:
        sts = boto3.client("sts")
        identity = sts.get_caller_identity()
        account_id = identity["Account"]
        caller_arn = identity["Arn"].replace(account_id, "<ACCOUNT_ID>")
        if args.anonymize:
            caller_arn = "arn:aws:iam::<ACCOUNT_ID>:user/<IAM_USER>"
    except (NoCredentialsError, PartialCredentialsError):
        print("Error: AWS credentials not found or incomplete.", file=sys.stderr)
        return 1
    except ClientError as exc:
        print(f"Error calling STS: {exc.response['Error']['Code']}", file=sys.stderr)
        return 1

    iam = boto3.client("iam")
    acc_result = audit_account_summary(iam)

    users_report: list[dict[str, Any]] = []
    try:
        paginator = iam.get_paginator("list_users")
        raw_users: list[dict[str, Any]] = []
        for page in paginator.paginate():
            raw_users.extend(page.get("Users", []))

        for idx, user_obj in enumerate(raw_users, start=1):
            display_name = f"user-{idx:02d}" if args.anonymize else user_obj["UserName"]
            users_report.append(
                audit_single_user(
                    iam=iam,
                    user_obj=user_obj,
                    display_name=display_name,
                    max_key_age_days=args.max_key_age,
                    anonymize=args.anonymize,
                )
            )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        print(f"Error listing IAM users ({code}).", file=sys.stderr)
        print(
            "Required read-only IAM actions: iam:GetAccountSummary, iam:ListUsers, "
            "iam:GetLoginProfile, iam:ListMFADevices, iam:ListAccessKeys, "
            "iam:GetAccessKeyLastUsed, iam:ListAttachedUserPolicies, "
            "iam:ListUserPolicies, iam:ListGroupsForUser.",
            file=sys.stderr,
        )
        return 1

    totals = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in acc_result["findings"]:
        totals[f["severity"]] = totals.get(f["severity"], 0) + 1
    for u in users_report:
        for f in u["findings"]:
            totals[f["severity"]] = totals.get(f["severity"], 0) + 1

    report = {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "caller_arn_sanitized": caller_arn,
        "max_key_age_days": args.max_key_age,
        "account_summary": acc_result["summary"],
        "account_findings": acc_result["findings"],
        "users": users_report,
        "finding_totals": totals,
    }

    print_report(report)

    if args.save_report:
        out_path = Path(__file__).resolve().parent / "report.local.json"
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Saved local report to: {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
