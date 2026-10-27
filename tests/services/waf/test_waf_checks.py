"""WAF-01 (regional ALB/API stages, global CloudFront) and WAF-02."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.apigw.collector import ApiGatewayCollector
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.elb.collector import ElbCollector
from awsccr.services.waf.checks.logging_is_not_enabled_for_amazon_waf_web_access_control_lists import (  # noqa: E501
    LoggingIsNotEnabledForAmazonWafWebAccessControlLists as WafLogging,
)
from awsccr.services.waf.checks.waf_is_not_in_use import WafIsNotInUse
from awsccr.services.waf.collector import WafCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
VISIBILITY = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": "m"}


@pytest.fixture
def waf(aws: None) -> Any:
    return boto3.client("wafv2", region_name=REGION)


@pytest.fixture
def v2(aws: None) -> Any:
    return boto3.client("elbv2", region_name=REGION)


def web_acl(waf: Any, name: str, scope: str = "REGIONAL") -> str:
    arn: str = waf.create_web_acl(
        Name=name, Scope=scope, DefaultAction={"Allow": {}}, VisibilityConfig=VISIBILITY
    )["Summary"]["ARN"]
    return arn


def alb(v2: Any, name: str, scheme: str = "internet-facing") -> str:
    ec2 = boto3.client("ec2", region_name=REGION)
    subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:2]
    arn: str = v2.create_load_balancer(Name=name, Subnets=subnets, Scheme=scheme)["LoadBalancers"][
        0
    ]["LoadBalancerArn"]
    return arn


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_regional_albs(session: AccountSession, waf: Any, v2: Any) -> None:
    protected = alb(v2, "protected")
    alb(v2, "bare-public")
    alb(v2, "bare-internal", scheme="internal")
    waf.associate_web_acl(WebACLArn=web_acl(waf, "acl"), ResourceArn=protected)
    result, status = run_check(WafIsNotInUse(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["protected"].compliant and res["protected"].details["web_acl"] == "acl"
    assert res["bare-public"].details["rating_condition"] == "Public endpoint"
    assert res["bare-internal"].details["rating_condition"] == "Private endpoint"


def test_regional_clean(session: AccountSession, waf: Any, v2: Any) -> None:
    waf.associate_web_acl(WebACLArn=web_acl(waf, "acl"), ResourceArn=alb(v2, "protected"))
    _, status = run_check(WafIsNotInUse(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_api_stages(session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None) -> None:
    monkeypatch.setattr(
        ApiGatewayCollector,
        "rest_apis",
        lambda self: [
            {"id": "a1", "name": "public-api", "endpointConfiguration": {"types": ["REGIONAL"]}},
            {"id": "a2", "name": "private-api", "endpointConfiguration": {"types": ["PRIVATE"]}},
        ],
    )
    stages = {
        "a1": [
            {
                "stageName": "prod",
                "webAclArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/edge/abc",
            },
            {"stageName": "dev"},
        ],
        "a2": [{"stageName": "prod"}],
    }
    monkeypatch.setattr(ApiGatewayCollector, "stages", lambda self, api: stages[api])
    result, status = run_check(WafIsNotInUse(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["public-api/prod"].compliant and res["public-api/prod"].details["web_acl"] == "edge"
    assert res["public-api/dev"].details["rating_condition"] == "Public endpoint"
    assert res["private-api/prod"].details["rating_condition"] == "Private endpoint"
    assert res["public-api/dev"].arn.endswith("::/restapis/a1/stages/dev")


def test_cloudfront_global_pass(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    monkeypatch.setattr(
        CloudFrontCollector,
        "distributions",
        lambda self: [
            {
                "Id": "E1",
                "DomainName": "a.cloudfront.net",
                "ARN": "arn:aws:cloudfront::123456789012:distribution/E1",
                "WebACLId": "arn:aws:wafv2:us-east-1:123456789012:global/webacl/cf/1",
            },
            {
                "Id": "E2",
                "DomainName": "b.cloudfront.net",
                "ARN": "arn:aws:cloudfront::123456789012:distribution/E2",
                "WebACLId": "",
            },
        ],
    )
    result, status = run_check(WafIsNotInUse(), session, region=None)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert res["arn:aws:cloudfront::123456789012:distribution/E1"].compliant
    assert not res["arn:aws:cloudfront::123456789012:distribution/E2"].compliant
    assert all(r.region is None for r in result.resources)


def test_nothing_to_protect(session: AccountSession, aws: None) -> None:
    for region in (REGION, None):
        _, status = run_check(WafIsNotInUse(), session, region)
        assert status is Status.NOT_APPLICABLE


def test_waf_lookup_denied(
    session: AccountSession, v2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    alb(v2, "lb")
    deny(monkeypatch, WafCollector, "web_acl_for_resource", "wafv2")
    result, status = run_check(WafIsNotInUse(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_listing_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    deny(monkeypatch, ElbCollector, "v2_load_balancers", "elbv2")
    _, status = run_check(WafIsNotInUse(), session, REGION)
    assert status is Status.ERROR
    deny(monkeypatch, CloudFrontCollector, "distributions", "cloudfront")
    _, status = run_check(WafIsNotInUse(), session, None)
    assert status is Status.ERROR


def test_waf_logging(session: AccountSession, waf: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    logged = web_acl(waf, "logged")
    web_acl(waf, "silent")
    real = WafCollector.logging_configuration
    monkeypatch.setattr(
        WafCollector,
        "logging_configuration",
        lambda self, scope, arn: (
            {"LogDestinationConfigs": ["arn:aws:logs:x:aws-waf-logs-a"]}
            if arn == logged
            else real(self, scope, arn)
        ),
    )
    result, status = run_check(WafLogging(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["logged"].compliant and not res["silent"].compliant


def test_waf_logging_cloudfront_scope(session: AccountSession, waf: Any) -> None:
    web_acl(waf, "edge", scope="CLOUDFRONT")
    result, status = run_check(WafLogging(), session, None)
    assert status is Status.VULNERABLE
    edge = by_name(result)["edge"]
    assert edge.details["scope"] == "CLOUDFRONT" and edge.region == "us-east-1"


def test_waf_logging_no_acls(session: AccountSession, aws: None) -> None:
    for region in (REGION, None):
        _, status = run_check(WafLogging(), session, region)
        assert status is Status.NOT_APPLICABLE


def test_waf_logging_clean(
    session: AccountSession, waf: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    web_acl(waf, "logged")
    monkeypatch.setattr(
        WafCollector, "logging_configuration", lambda self, s, a: {"LogDestinationConfigs": ["x"]}
    )
    _, status = run_check(WafLogging(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_waf_logging_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    deny(monkeypatch, WafCollector, "web_acls", "wafv2")
    _, status = run_check(WafLogging(), session, REGION)
    assert status is Status.ERROR
