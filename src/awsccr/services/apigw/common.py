"""Helpers shared by the API Gateway (REST) checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.apigw.collector import ApiGatewayCollector

# (compliant, reason, details) for one stage.
Verdict = tuple[bool, str, dict[str, Any]]
PUBLIC = "Public endpoint"
PRIVATE = "Private endpoint"


def endpoint_types(api: dict[str, Any]) -> list[str]:
    return list((api.get("endpointConfiguration") or {}).get("types") or ["EDGE"])


def stage_arn(ctx: CheckContext, api_id: str, stage: str) -> str:
    return f"arn:{ctx.partition}:apigateway:{ctx.api_region}::/restapis/{api_id}/stages/{stage}"


def method_setting(stage: dict[str, Any], key: str) -> Any:
    """The stage-wide ("*/*") method setting."""
    return ((stage.get("methodSettings") or {}).get("*/*") or {}).get(key)


def each_stage(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[dict[str, Any], dict[str, Any]], Verdict | None],
) -> CheckResult:
    """Per REST stage; ``None`` skips it; a failure is an error, never compliant."""
    apigw = ctx.collector(ApiGatewayCollector)
    apis = apigw.rest_apis()
    for api in apis:
        try:
            stages = apigw.stages(api["id"])
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        for stage in stages:
            verdict = evaluate(api, stage)
            if verdict is None:
                continue
            compliant, reason, details = verdict
            arn = stage_arn(ctx, api["id"], stage["stageName"])
            result.add(
                ctx.resource(
                    "apigateway-stage",
                    name=f"{api.get('name')}/{stage['stageName']}",
                    id=arn,
                    arn=arn,
                    compliant=compliant,
                    reason=reason,
                    details={"api_id": api["id"], "endpoint_types": endpoint_types(api), **details},
                )
            )
    if not result.resources and not result.errors:
        result.note("No API Gateway REST stages in this region.")
    return result
