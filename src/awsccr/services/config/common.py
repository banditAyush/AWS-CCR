"""Helpers shared by the AWS Config checks: one region-level resource each."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.config.collector import ConfigCollector


def recorders_with_status(ctx: CheckContext) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    config = ctx.collector(ConfigCollector)
    recorders = config.recorders()
    status = config.recorder_status() if recorders else {}
    return [(r, status.get(str(r.get("name")), {})) for r in recorders]


def add_region(
    ctx: CheckContext,
    result: CheckResult,
    resource_type: str,
    recorders: list[dict[str, Any]],
    compliant: bool,
    reason: str,
    details: dict[str, Any],
) -> CheckResult:
    names = [str(r.get("name")) for r in recorders]
    result.add(
        ctx.resource(
            resource_type,
            name=", ".join(names) if names else "AWS Config",
            id=f"{ctx.account_id}:{ctx.region}:{resource_type}",
            arn="",
            compliant=compliant,
            reason=reason,
            details={"recorders": names, **details},
        )
    )
    return result
