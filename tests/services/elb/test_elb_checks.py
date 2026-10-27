"""ELB-01..ELB-03 and ELBV2-01..ELBV2-02 against moto."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.elb.checks.app_load_balancer_using_insecure_ssl_protocols import (
    AppLoadBalancerUsingInsecureSslProtocols as Tls,
)
from awsccr.services.elb.checks.elb_access_logging_disabled import (
    ElbAccessLoggingDisabled as Logging,
)
from awsccr.services.elb.checks.review_elb_security_groups_for_unrestricted_access import (
    ReviewElbSecurityGroupsForUnrestrictedAccess as OpenSg,
)
from awsccr.services.elb.collector import ElbCollector
from awsccr.services.elbv2.checks.drop_invalid_header_fields_disabled_for_albs import (
    DropInvalidHeaderFieldsDisabledForAlbs as DropHeaders,
)
from awsccr.services.elbv2.checks.elb_deletion_protection_disabled import (
    ElbDeletionProtectionDisabled as DeletionProtection,
)
from tests.helpers import deny, run_check

REGION = "us-east-1"
ALL_CHECKS = [Logging, OpenSg, Tls, DeletionProtection, DropHeaders]


@pytest.fixture
def v2(aws: None) -> Any:
    return boto3.client("elbv2", region_name=REGION)


@pytest.fixture
def elb(aws: None) -> Any:
    return boto3.client("elb", region_name=REGION)


@pytest.fixture
def ec2(aws: None) -> Any:
    return boto3.client("ec2", region_name=REGION)


def sg(ec2: Any, name: str, cidr: str) -> str:
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid: str = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "IpRanges": [{"CidrIp": cidr}]}
        ],
    )
    return gid


def alb(
    v2: Any, ec2: Any, name: str, sgs: list[str] | None = None, kind: str = "application"
) -> str:
    subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:2]
    kw: dict[str, Any] = {"SecurityGroups": sgs} if sgs else {}
    arn: str = v2.create_load_balancer(Name=name, Subnets=subnets, Type=kind, **kw)[
        "LoadBalancers"
    ][0]["LoadBalancerArn"]
    return arn


def classic(elb: Any, name: str, **kw: Any) -> None:
    elb.create_load_balancer(
        LoadBalancerName=name,
        AvailabilityZones=["us-east-1a"],
        Listeners=kw.pop(
            "listeners", [{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}]
        ),
        **kw,
    )


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def set_attr(v2: Any, arn: str, key: str, value: str) -> None:
    v2.modify_load_balancer_attributes(
        LoadBalancerArn=arn, Attributes=[{"Key": key, "Value": value}]
    )


def test_access_logging(session: AccountSession, v2: Any, elb: Any, ec2: Any) -> None:
    boto3.client("s3", region_name=REGION).create_bucket(Bucket="lb-logs")
    logged = alb(v2, ec2, "logged")
    set_attr(v2, logged, "access_logs.s3.enabled", "true")
    set_attr(v2, logged, "access_logs.s3.bucket", "lb-logs")
    alb(v2, ec2, "silent")
    classic(elb, "old")
    result, status = run_check(Logging(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["logged"].compliant and res["logged"].details["s3_bucket"] == "lb-logs"
    assert not res["silent"].compliant
    assert not res["old"].compliant and res["old"].resource_type == "elb-classic"
    assert res["old"].arn.endswith(":loadbalancer/old")


def test_access_logging_clean(session: AccountSession, v2: Any, ec2: Any) -> None:
    logged = alb(v2, ec2, "logged")
    set_attr(v2, logged, "access_logs.s3.enabled", "true")
    _, status = run_check(Logging(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_security_groups(session: AccountSession, v2: Any, ec2: Any) -> None:
    alb(v2, ec2, "open", [sg(ec2, "lb-open", "0.0.0.0/0")])
    alb(v2, ec2, "closed", [sg(ec2, "lb-closed", "10.0.0.0/8")])
    result, status = run_check(OpenSg(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["open"].compliant and res["closed"].compliant


def test_security_groups_clean(session: AccountSession, v2: Any, ec2: Any) -> None:
    alb(v2, ec2, "closed", [sg(ec2, "lb-closed", "10.0.0.0/8")])
    _, status = run_check(OpenSg(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def https_listener(v2: Any, lb: str, policy: str) -> None:
    cert = boto3.client("acm", region_name=REGION).request_certificate(DomainName="example.com")[
        "CertificateArn"
    ]
    vpc = boto3.client("ec2", region_name=REGION).describe_vpcs()["Vpcs"][0]["VpcId"]
    tg = v2.create_target_group(Name=f"tg-{policy[-4:]}", Protocol="HTTP", Port=80, VpcId=vpc)[
        "TargetGroups"
    ][0]["TargetGroupArn"]
    v2.create_listener(
        LoadBalancerArn=lb,
        Protocol="HTTPS",
        Port=443,
        SslPolicy=policy,
        Certificates=[{"CertificateArn": cert}],
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
    )


def test_tls_policies(session: AccountSession, v2: Any, ec2: Any) -> None:
    https_listener(v2, alb(v2, ec2, "legacy"), "ELBSecurityPolicy-2016-08")
    https_listener(v2, alb(v2, ec2, "modern"), "ELBSecurityPolicy-TLS-1-2-2017-01")
    alb(v2, ec2, "http-only")
    result, status = run_check(Tls(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["legacy"].compliant and "TLSv1.1" in res["legacy"].reason
    assert res["modern"].compliant
    assert "http-only" not in res


def test_tls_clean(session: AccountSession, v2: Any, ec2: Any) -> None:
    https_listener(v2, alb(v2, ec2, "modern"), "ELBSecurityPolicy-TLS-1-2-2017-01")
    _, status = run_check(Tls(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_tls_classic_policy_attributes(
    session: AccountSession, elb: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    classic(
        elb,
        "old-https",
        listeners=[
            {
                "Protocol": "HTTPS",
                "LoadBalancerPort": 443,
                "InstancePort": 80,
                "SSLCertificateId": "arn:aws:iam::123456789012:server-certificate/x",
            }
        ],
    )
    raw = elb.describe_load_balancers()["LoadBalancerDescriptions"]
    raw[0]["ListenerDescriptions"][0]["PolicyNames"] = ["legacy-policy"]
    monkeypatch.setattr(ElbCollector, "classic_load_balancers", lambda self: raw)
    monkeypatch.setattr(
        ElbCollector,
        "classic_policies",
        lambda self, n: [
            {
                "PolicyName": "legacy-policy",
                "PolicyAttributeDescriptions": [
                    {"AttributeName": "Protocol-TLSv1", "AttributeValue": "true"},
                    {"AttributeName": "Protocol-TLSv1.2", "AttributeValue": "true"},
                ],
            }
        ],
    )
    result, status = run_check(Tls(), session, REGION)
    assert status is Status.VULNERABLE
    assert by_name(result)["old-https"].details["insecure_protocols"] == ["TLSv1"]


def test_deletion_protection_and_headers(
    session: AccountSession, v2: Any, ec2: Any, elb: Any
) -> None:
    safe = alb(v2, ec2, "safe")
    set_attr(v2, safe, "deletion_protection.enabled", "true")
    set_attr(v2, safe, "routing.http.drop_invalid_header_fields.enabled", "true")
    alb(v2, ec2, "loose")
    alb(v2, ec2, "nlb", kind="network")
    classic(elb, "old")
    dp, dp_status = run_check(DeletionProtection(), session, REGION)
    dh, dh_status = run_check(DropHeaders(), session, REGION)
    assert dp_status is Status.VULNERABLE and dh_status is Status.VULNERABLE
    d, h = by_name(dp), by_name(dh)
    assert d["safe"].compliant and not d["loose"].compliant and "old" not in d
    assert "nlb" in d and "nlb" not in h  # headers: ALBs only
    assert h["safe"].compliant and not h["loose"].compliant


def test_deletion_protection_clean(session: AccountSession, v2: Any, ec2: Any) -> None:
    safe = alb(v2, ec2, "safe")
    set_attr(v2, safe, "deletion_protection.enabled", "true")
    set_attr(v2, safe, "routing.http.drop_invalid_header_fields.enabled", "true")
    for check in (DeletionProtection, DropHeaders):
        _, status = run_check(check(), session, REGION)
        assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_load_balancers(session: AccountSession, check: type) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, ElbCollector, "v2_load_balancers", "elbv2")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
