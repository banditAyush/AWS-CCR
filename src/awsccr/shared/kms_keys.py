"""Who manages the KMS key protecting a resource (encryption-at-rest checks, D-053).

Used by the "not using CMK" checks of SQS, Secrets Manager, DynamoDB, ECR,
Glue, SSM, EFS, SageMaker, WorkSpaces, Kinesis Firehose, AppFlow and Backup.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.services.kms.collector import KmsCollector

CUSTOMER = "CUSTOMER"
NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"


def key_manager(ctx: CheckContext, key_id: str | None) -> str:
    """``CUSTOMER``, ``AWS`` (AWS managed), ``AWS_OWNED`` (no key) or DescribeKey's value.

    ``alias/aws/...`` is AWS managed without a call. A key ARN in another account
    is customer managed (AWS managed keys cannot be shared). Anything else is read
    with DescribeKey in the key's region; a failure raises ``AwsCallError``.
    """
    if not key_id:
        return "AWS_OWNED"
    key = str(key_id)
    if key.startswith("alias/aws/") or ":alias/aws/" in key:
        return "AWS"
    region: str | None = None
    parts = key.split(":")
    if key.startswith("arn:") and len(parts) >= 6:
        region = parts[3] or None
        if parts[4] and parts[4] != ctx.account_id:
            return CUSTOMER
    return str(ctx.collector(KmsCollector, region).describe_key(key).get("KeyManager") or "UNKNOWN")


def cmk_verdict(
    ctx: CheckContext,
    encrypted: bool,
    key_id: str | None,
    *,
    unencrypted: str = "Data is not encrypted at rest.",
    default_key: str = "Encrypted with an AWS managed or AWS owned key, not a CMK.",
) -> tuple[bool, str, dict[str, Any]]:
    """Encryption at rest: unencrypted, AWS managed/owned key, or customer managed key."""
    details: dict[str, Any] = {"encrypted": encrypted, "kms_key_id": key_id}
    if not encrypted:
        details["rating_condition"] = NO_ENCRYPTION
        return False, unencrypted, details
    if not key_id:
        details["rating_condition"] = NOT_CMK
        return False, default_key, details
    manager = key_manager(ctx, key_id)
    details["key_manager"] = manager
    if manager == CUSTOMER:
        return True, "Encrypted with a customer managed KMS key.", details
    details["rating_condition"] = NOT_CMK
    return False, "Encrypted with an AWS managed KMS key, not a CMK.", details
