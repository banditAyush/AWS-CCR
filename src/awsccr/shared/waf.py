"""WAF coverage of internet-facing resources (owner: WAF-01; APIGW-01 and CF-02 reuse it).

Covered resource types: Application Load Balancers and API Gateway REST stages
(regional) and CloudFront distributions (global). AppSync, Cognito user pools,
App Runner and Verified Access are not covered (D-047).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.apigw.collector import ApiGatewayCollector
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.elb.collector import ElbCollector
from awsccr.services.waf.collector import WafCollector

PUBLIC = "Public endpoint"
PRIVATE = "Private endpoint"


def _add(
    ctx: CheckContext,
    result: CheckResult,
    rtype: str,
    name: str,
    arn: str,
    acl: str | None,
    public: bool,
    extra: dict[str, Any],
) -> None:
    result.add(
        ctx.resource(
            rtype,
            name=name,
            id=arn,
            arn=arn,
            compliant=bool(acl),
            reason=f"Protected by web ACL {acl}." if acl else "No AWS WAF web ACL associated.",
            details={
                "web_acl": acl,
                "rating_condition": None if acl else (PUBLIC if public else PRIVATE),
                **extra,
            },
        )
    )


def evaluate_albs(ctx: CheckContext, result: CheckResult) -> None:
    waf = ctx.collector(WafCollector)
    for lb in ctx.collector(ElbCollector).v2_load_balancers():
        if lb.get("Type") != "application":
            continue
        try:
            acl = waf.web_acl_for_resource(lb["LoadBalancerArn"])
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        _add(
            ctx,
            result,
            "elbv2-application",
            lb["LoadBalancerName"],
            lb["LoadBalancerArn"],
            (acl or {}).get("Name"),
            lb.get("Scheme") == "internet-facing",
            {"scheme": lb.get("Scheme")},
        )


def evaluate_api_stages(ctx: CheckContext, result: CheckResult) -> None:
    apigw = ctx.collector(ApiGatewayCollector)
    for api in apigw.rest_apis():
        types = (api.get("endpointConfiguration") or {}).get("types") or ["EDGE"]
        try:
            stages = apigw.stages(api["id"])
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        for stage in stages:
            arn = (
                f"arn:{ctx.partition}:apigateway:{ctx.api_region}::/restapis/{api['id']}"
                f"/stages/{stage['stageName']}"
            )
            acl = stage.get("webAclArn")
            _add(
                ctx,
                result,
                "apigateway-stage",
                f"{api.get('name')}/{stage['stageName']}",
                arn,
                str(acl).rsplit("/", 2)[-2] if acl else None,
                "PRIVATE" not in types,
                {"api_id": api["id"], "endpoint_types": types, "web_acl_arn": acl},
            )


def evaluate_distributions(ctx: CheckContext, result: CheckResult) -> None:
    for dist in ctx.collector(CloudFrontCollector).distributions():
        acl = dist.get("WebACLId") or None
        _add(
            ctx,
            result,
            "cloudfront-distribution",
            f"{dist['Id']} ({dist.get('DomainName')})",
            str(dist.get("ARN", dist["Id"])),
            acl,
            True,
            {
                "enabled": dist.get("Enabled"),
                "aliases": (dist.get("Aliases") or {}).get("Items", []),
            },
        )
