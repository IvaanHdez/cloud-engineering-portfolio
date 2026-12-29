# 00 - AWS CLI Infrastructure Inspector

Read-only Bash script using AWS CLI to perform a quick inventory check of an AWS account without creating resources or incurring costs.

## What It Checks

1. **Caller identity (STS):** Displays the active IAM ARN with the 12-digit AWS account ID masked (`<ACCOUNT_ID>`).
2. **VPCs:** Lists VPCs (`VpcId`, `CidrBlock`, `IsDefault`) in the active region.
3. **EC2 instances:** Lists instances (`InstanceId`, `InstanceType`, `State`) in the active region.
4. **S3 buckets:** Lists global S3 bucket names.

## Prerequisites

- AWS CLI v2 configured with a dedicated IAM user (never root)
- Bash (Linux, macOS, or Git Bash on Windows)
- Minimum read-only IAM permissions:
  - `sts:GetCallerIdentity`
  - `ec2:DescribeVpcs`
  - `ec2:DescribeInstances`
  - `s3:ListAllMyBuckets`

## Usage

```bash
chmod +x inspect_aws.sh
./inspect_aws.sh
```

To inspect a different region without changing your default CLI config:

```bash
AWS_REGION=us-west-2 ./inspect_aws.sh
```

## Sample Output (Sanitized)

```text
==========================================
 AWS Infrastructure Inspector (Read-Only)
 Fecha (UTC): 2026-01-01 12:00:00
 Región:      us-east-1
==========================================

[1/4] Identidad STS (sanitizada)
arn:aws:iam::<ACCOUNT_ID>:user/<IAM_USER>

[2/4] VPCs en us-east-1
--------------------------------------------------
|                  DescribeVpcs                  |
+---------------+----------+---------------------+
|   CidrBlock   | Default  |        VpcId        |
+---------------+----------+---------------------+
| 172.31.0.0/16 |  True    | vpc-0123456789abcde |
+---------------+----------+---------------------+

[3/4] Instancias EC2 en us-east-1
Sin instancias EC2 activas.

[4/4] Buckets S3 (global)
Sin buckets S3.

Inspección finalizada.
```

## Security Notes

- The script is strictly read-only and never modifies AWS resources.
- Account IDs are masked in terminal output to prevent accidental exposure.
- Real resource IDs, credentials, and raw reports are excluded from version control.
