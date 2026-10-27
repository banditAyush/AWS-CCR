"""Helpers shared by the AWS Backup checks and reused by EFS, SageMaker, WorkSpaces,
Kinesis Firehose, AppFlow and Network Firewall: the per-item loop and naming.

The KMS key helpers moved to ``shared/kms_keys.py`` (D-053).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult

# (compliant, reason, details) for one resource.
Verdict = tuple[bool, str, dict[str, Any]]
# (name, id, arn) for one resource.
Ident = tuple[str, str, str]


def evaluate_items(
    ctx: CheckContext,
    result: CheckResult,
    resource_type: str,
    items: Iterable[dict[str, Any]],
    ident: Callable[[dict[str, Any]], Ident],
    evaluate: Callable[[dict[str, Any]], Verdict],
) -> CheckResult:
    """Evaluate each item; a failed item is recorded as an error, never compliant."""
    for item in items:
        try:
            name, rid, arn = ident(item)
            compliant, reason, details = evaluate(item)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                resource_type,
                name=name,
                id=rid,
                arn=arn,
                compliant=compliant,
                reason=reason,
                details=details,
            )
        )
    return result


def labelled(name: str | None, rid: str) -> str:
    """``name (id)`` when a distinct name exists, else the ID."""
    return f"{name} ({rid})" if name and name != rid else rid


def no_resources(result: CheckResult, kind: str) -> CheckResult:
    if not result.resources and not result.errors:
        result.note(f"No {kind} in this region.")
    return result
