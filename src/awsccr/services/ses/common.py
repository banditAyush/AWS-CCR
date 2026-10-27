"""Helpers shared by the SES checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ses.collector import SesCollector

# (compliant, reason, details) for one identity.
Verdict = tuple[bool, str, dict[str, Any]]


def each_identity(
    ctx: CheckContext,
    evaluate: Callable[[dict[str, Any]], Verdict],
) -> CheckResult:
    result = ctx.result()
    ses = ctx.collector(SesCollector)
    identities = ses.identities()
    if not identities:
        result.note("No SES identities in this region.")
    for item in identities:
        name = str(item["IdentityName"])
        try:
            identity = ses.identity(name)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        compliant, reason, details = evaluate(identity)
        result.add(
            ctx.resource(
                "ses-identity",
                name=name,
                id=name,
                arn=ctx.arn("ses", f"identity/{name}"),
                compliant=compliant,
                reason=reason,
                details={"identity_type": identity.get("IdentityType"), **details},
            )
        )
    return result
