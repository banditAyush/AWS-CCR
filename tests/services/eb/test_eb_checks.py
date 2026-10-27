"""EB-01 access logging and EB-02 HTTPS enforcement for Beanstalk load balancers.

moto has no DescribeEnvironmentResources: it is stubbed to point environments
at load balancers created in moto.
"""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.eb.checks.access_logging_disabled_for_beanstalk_alb import (
    AccessLoggingDisabledForBeanstalkAlb,
)
from awsccr.services.eb.checks.https_not_enforced_for_beanstalk_load_balancers import (
    HttpsNotEnforcedForBeanstalkLoadBalancers,
)
from awsccr.services.eb.collector import EbCollector
from awsccr.services.elb.collector import ElbCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
CHECKS = [AccessLoggingDisabledForBeanstalkAlb, HttpsNotEnforcedForBeanstalkLoadBalancers]


@pytest.fixture
def world(aws: None, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Environments 'webapp' (ALB), 'legacy' (Classic) and 'worker' (no load balancer)."""
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{REGION}{z}")[
            "Subnet"
        ]["SubnetId"]
        for i, z in enumerate("ab")
    ]
    elbv2 = boto3.client("elbv2", region_name=REGION)
    alb = elbv2.create_load_balancer(Name="awseb-alb", Subnets=subnets)["LoadBalancers"][0][
        "LoadBalancerArn"
    ]
    elb = boto3.client("elb", region_name=REGION)
    elb.create_load_balancer(
        LoadBalancerName="awseb-classic",
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}],
        AvailabilityZones=[f"{REGION}a"],
    )
    eb = boto3.client("elasticbeanstalk", region_name=REGION)
    eb.create_application(ApplicationName="app")
    for name in ("webapp", "legacy", "worker"):
        eb.create_environment(ApplicationName="app", EnvironmentName=name)
    lbs = {"webapp": [{"Name": alb}], "legacy": [{"Name": "awseb-classic"}], "worker": []}

    def resources(self: EbCollector, env_id: str) -> dict[str, Any]:
        return {"LoadBalancers": lbs[env_id]}

    monkeypatch.setattr(EbCollector, "environment_resources", resources)
    return {"alb": alb, "elbv2": elbv2, "elb": elb, "lbs": lbs}


def by_env(result: Any) -> dict[str, Any]:
    return {r.details["environment"]: r for r in result.resources}


def test_access_logging(session: AccountSession, world: dict[str, Any]) -> None:
    world["elbv2"].modify_load_balancer_attributes(
        LoadBalancerArn=world["alb"],
        Attributes=[
            {"Key": "access_logs.s3.enabled", "Value": "true"},
            {"Key": "access_logs.s3.bucket", "Value": "logs"},
        ],
    )
    result, status = run_check(AccessLoggingDisabledForBeanstalkAlb(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_env(result)
    assert res["webapp"].compliant and res["webapp"].name == "webapp (awseb-alb)"
    assert not res["legacy"].compliant
    assert "worker" not in res and any("worker" in n for n in result.notes)


def test_access_logging_clean(session: AccountSession, world: dict[str, Any]) -> None:
    world["lbs"]["legacy"] = []
    world["elbv2"].modify_load_balancer_attributes(
        LoadBalancerArn=world["alb"],
        Attributes=[{"Key": "access_logs.s3.enabled", "Value": "true"}],
    )
    _, status = run_check(AccessLoggingDisabledForBeanstalkAlb(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def listener(elbv2: Any, alb: str, port: int, protocol: str, action: dict[str, Any]) -> None:
    kw: dict[str, Any] = {}
    if protocol == "HTTPS":
        acm = boto3.client("acm", region_name=REGION)
        cert = acm.request_certificate(DomainName="example.com")["CertificateArn"]
        kw["Certificates"] = [{"CertificateArn": cert}]
    elbv2.create_listener(
        LoadBalancerArn=alb, Protocol=protocol, Port=port, DefaultActions=[action], **kw
    )


REDIRECT = {
    "Type": "redirect",
    "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"},
}
FIXED = {"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "200"}}


def test_https_enforced(session: AccountSession, world: dict[str, Any]) -> None:
    world["lbs"]["legacy"] = []
    listener(world["elbv2"], world["alb"], 443, "HTTPS", FIXED)
    listener(world["elbv2"], world["alb"], 80, "HTTP", REDIRECT)
    result, status = run_check(HttpsNotEnforcedForBeanstalkLoadBalancers(), session, REGION)
    assert status is Status.NOT_VULNERABLE, [r.reason for r in result.resources]


def test_https_not_enforced(session: AccountSession, world: dict[str, Any]) -> None:
    listener(world["elbv2"], world["alb"], 443, "HTTPS", FIXED)
    listener(world["elbv2"], world["alb"], 80, "HTTP", FIXED)
    result, status = run_check(HttpsNotEnforcedForBeanstalkLoadBalancers(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_env(result)
    assert "HTTP:80" in res["webapp"].reason
    assert not res["legacy"].compliant and res["legacy"].reason == "No HTTPS/TLS listener."


@pytest.mark.parametrize("check", CHECKS)
def test_no_environments(session: AccountSession, aws: None, check: type) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize(
    ("cls", "method"),
    [
        (EbCollector, "environments"),
        (EbCollector, "environment_resources"),
        (ElbCollector, "v2_load_balancers"),
    ],
)
def test_denied(
    session: AccountSession,
    world: dict[str, Any],
    check: type,
    cls: type,
    method: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    deny(monkeypatch, cls, method, "elasticbeanstalk")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources


@pytest.mark.parametrize("check", CHECKS)
def test_attributes_denied_and_missing_lb(
    session: AccountSession, world: dict[str, Any], check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    world["lbs"]["legacy"] = [{"Name": "gone"}]
    deny(monkeypatch, ElbCollector, "v2_attributes", "elbv2")
    deny(monkeypatch, ElbCollector, "listeners", "elbv2")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources
    assert any(e.error_type == "NotFound" for e in result.errors)


def test_http_path_rule_forwarding_is_not_enforced(
    session: AccountSession, world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """D-053: a redirecting default action is not enough if a path rule forwards HTTP."""
    world["lbs"]["legacy"] = []
    listener(world["elbv2"], world["alb"], 443, "HTTPS", FIXED)
    listener(world["elbv2"], world["alb"], 80, "HTTP", REDIRECT)
    monkeypatch.setattr(
        ElbCollector,
        "rules",
        lambda self, arn: [
            {"IsDefault": True, "Actions": [REDIRECT]},
            {"IsDefault": False, "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}]},
        ],
    )
    result, status = run_check(HttpsNotEnforcedForBeanstalkLoadBalancers(), session, REGION)
    assert status is Status.VULNERABLE
    assert "HTTP:80" in by_env(result)["webapp"].reason
