"""Helpers shared by the DynamoDB checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ddb.collector import DynamoDbCollector

# (compliant, reason, details) for one table.
Verdict = tuple[bool, str, dict[str, Any]]


def each_table(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[dict[str, Any]], Verdict],
    names: list[str] | None = None,
) -> CheckResult:
    ddb = ctx.collector(DynamoDbCollector)
    names = ddb.table_names() if names is None else names
    if not names:
        result.note("No DynamoDB tables in this region.")
    for name in names:
        try:
            table = ddb.table(name)
            compliant, reason, details = evaluate(table)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "dynamodb-table",
                name=name,
                id=str(table.get("TableId") or name),
                arn=str(table.get("TableArn") or ctx.arn("dynamodb", f"table/{name}")),
                compliant=compliant,
                reason=reason,
                details={"table_status": table.get("TableStatus"), **details},
            )
        )
    return result
