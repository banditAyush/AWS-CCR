"""APIGW-05: API Gateway access logging disabled (v2).

HTTP and WebSocket API stages (API Gateway v2) and REST stages, so no stage
type is missed (D-048). v2 APIs have public endpoints.
"""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.apigw.collector import ApiGatewayCollector
from awsccr.services.apigw.common import PRIVATE, PUBLIC, stage_arn


class ApiGatewayAccessLoggingDisabledV2(Check):
    id = "APIGW-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        apigw = ctx.collector(ApiGatewayCollector)
        rows: list[tuple[str, str, str, str | None, bool, str]] = []
        for api in apigw.v2_apis():
            try:
                stages = apigw.v2_stages(api["ApiId"])
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            for s in stages:
                arn = (
                    f"arn:{ctx.partition}:apigateway:{ctx.api_region}::/apis/{api['ApiId']}"
                    f"/stages/{s['StageName']}"
                )
                dest = (s.get("AccessLogSettings") or {}).get("DestinationArn")
                rows.append(
                    (
                        f"{api.get('Name')}/{s['StageName']}",
                        arn,
                        "apigatewayv2-stage",
                        dest,
                        True,
                        str(api.get("ProtocolType")),
                    )
                )
        for api in apigw.rest_apis():
            try:
                stages = apigw.stages(api["id"])
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            types = (api.get("endpointConfiguration") or {}).get("types") or ["EDGE"]
            for s in stages:
                dest = (s.get("accessLogSettings") or {}).get("destinationArn")
                rows.append(
                    (
                        f"{api.get('name')}/{s['stageName']}",
                        stage_arn(ctx, api["id"], s["stageName"]),
                        "apigateway-stage",
                        dest,
                        "PRIVATE" not in types,
                        "REST",
                    )
                )
        for name, arn, rtype, dest, public, protocol in rows:
            result.add(
                ctx.resource(
                    rtype,
                    name=name,
                    id=arn,
                    arn=arn,
                    compliant=bool(dest),
                    reason=f"Access logs to {dest}." if dest else "Access logging is disabled.",
                    details={
                        "protocol": protocol,
                        "destination": dest,
                        "rating_condition": None if dest else (PUBLIC if public else PRIVATE),
                    },
                )
            )
        if not rows and not result.errors:
            result.note("No API Gateway stages in this region.")
        return result
