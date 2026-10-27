"""Helpers shared by the KMS checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.kms.collector import KmsCollector

# (compliant, reason, details) for one key.
Verdict = tuple[bool, str, dict[str, Any]]


def customer_keys(ctx: CheckContext) -> list[dict[str, Any]]:
    """Customer managed keys that are not pending deletion."""
    return [
        k
        for k in ctx.collector(KmsCollector).all_keys()
        if k.get("KeyManager") == "CUSTOMER" and k.get("KeyState") != "PendingDeletion"
    ]


def each_key(
    ctx: CheckContext,
    result: CheckResult,
    keys: list[dict[str, Any]],
    evaluate: Callable[[KmsCollector, dict[str, Any]], Verdict],
) -> CheckResult:
    kms = ctx.collector(KmsCollector)
    if not keys:
        result.note("No customer managed KMS keys in this region.")
    for key in keys:
        try:
            compliant, reason, details = evaluate(kms, key)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "kms-key",
                name=str(key.get("Description") or key["KeyId"])[:80] + f" ({key['KeyId']})",
                id=str(key["KeyId"]),
                arn=str(key.get("Arn", "")),
                compliant=compliant,
                reason=reason,
                details={
                    "key_spec": key.get("KeySpec"),
                    "key_state": key.get("KeyState"),
                    "origin": key.get("Origin"),
                    **details,
                },
            )
        )
    return result
