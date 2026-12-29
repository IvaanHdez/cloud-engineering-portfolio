#!/usr/bin/env bash
set -u
export AWS_PAGER=""

REGION="${AWS_REGION:-$(aws configure get region 2>/dev/null || echo 'us-east-1')}"

echo "=========================================="
echo " AWS Infrastructure Inspector (Read-Only)"
echo " Fecha (UTC): $(date -u '+%Y-%m-%d %H:%M:%S')"
echo " Región:      $REGION"
echo "=========================================="

echo ""
echo "[1/4] Identidad STS (sanitizada)"
if RAW_ARN=$(aws sts get-caller-identity --query 'Arn' --output text 2>&1); then
  echo "$RAW_ARN" | sed -E 's/[0-9]{12}/<ACCOUNT_ID>/g'
else
  echo "Error al consultar STS: $RAW_ARN"
fi

echo ""
echo "[2/4] VPCs en $REGION"
if VPC_OUT=$(aws ec2 describe-vpcs --region "$REGION" \
  --query 'Vpcs[].{VpcId:VpcId,CidrBlock:CidrBlock,Default:IsDefault}' \
  --output table 2>&1); then
  echo "${VPC_OUT:-Sin VPCs encontradas.}"
else
  echo "Sin acceso o error en EC2 (VPCs): $VPC_OUT"
fi

echo ""
echo "[3/4] Instancias EC2 en $REGION"
if EC2_OUT=$(aws ec2 describe-instances --region "$REGION" \
  --query 'Reservations[].Instances[].{ID:InstanceId,Tipo:InstanceType,Estado:State.Name}' \
  --output table 2>&1); then
  echo "${EC2_OUT:-Sin instancias EC2 activas.}"
else
  echo "Sin acceso o error en EC2 (Instancias): $EC2_OUT"
fi

echo ""
echo "[4/4] Buckets S3 (global)"
if S3_OUT=$(aws s3api list-buckets --query 'Buckets[].Name' --output text 2>&1); then
  if [ -z "$S3_OUT" ] || [ "$S3_OUT" = "None" ]; then
    echo "Sin buckets S3."
  else
    echo "$S3_OUT"
  fi
else
  echo "Sin acceso o error en S3: $S3_OUT"
fi

echo ""
echo "Inspección finalizada."
