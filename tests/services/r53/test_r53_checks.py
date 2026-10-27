"""R53-01..R53-04: query logging, DNSSEC, dangling records, SPF (global checks)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.r53.checks.dangling_dns_records_present import DanglingDnsRecordsPresent
from awsccr.services.r53.checks.dns_query_logging_is_disabled import DnsQueryLoggingIsDisabled
from awsccr.services.r53.checks.dnssec_signing_disabled import DnssecSigningDisabled
from awsccr.services.r53.checks.spf_not_in_use import SpfNotInUse, spf_policies, txt_value
from awsccr.services.r53.collector import R53Collector, zone_id
from tests.helpers import deny, run_check

REGION = "us-east-1"
CHECKS = [DnsQueryLoggingIsDisabled, DnssecSigningDisabled, DanglingDnsRecordsPresent, SpfNotInUse]


@pytest.fixture
def r53(aws: None) -> Any:
    return boto3.client("route53", region_name=REGION)


def zone(r53: Any, name: str, vpc: str | None = None) -> str:
    kw: dict[str, Any] = {}
    if vpc:
        kw = {"VPC": {"VPCRegion": REGION, "VPCId": vpc}, "HostedZoneConfig": {"PrivateZone": True}}
    zid: str = r53.create_hosted_zone(Name=name, CallerReference=name + str(vpc), **kw)[
        "HostedZone"
    ]["Id"]
    return zone_id(zid)


def records(r53: Any, zid: str, *sets: dict[str, Any]) -> None:
    r53.change_resource_record_sets(
        HostedZoneId=zid,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in sets]},
    )


def rr(name: str, rtype: str, *values: str) -> dict[str, Any]:
    return {
        "Name": name,
        "Type": rtype,
        "TTL": 60,
        "ResourceRecords": [{"Value": v} for v in values],
    }


def alias(name: str, target: str, rtype: str = "A") -> dict[str, Any]:
    return {
        "Name": name,
        "Type": rtype,
        "AliasTarget": {
            "HostedZoneId": "Z2FDTNDATAQYW2",
            "DNSName": target,
            "EvaluateTargetHealth": False,
        },
    }


def vpc() -> str:
    vid: str = boto3.client("ec2", region_name=REGION).create_vpc(CidrBlock="10.0.0.0/16")["Vpc"][
        "VpcId"
    ]
    return vid


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


# ---------------------------------------------------------------- R53-01


def test_query_logging(session: AccountSession, r53: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    logged = zone(r53, "logged.com")
    zone(r53, "quiet.com")
    v1, v2 = vpc(), vpc()
    zone(r53, "on.internal", v1)
    zone(r53, "off.internal", v2)
    rs = boto3.client("route53resolver", region_name=REGION)
    cfg = rs.create_resolver_query_log_config(
        Name="q",
        DestinationArn="arn:aws:logs:us-east-1:123456789012:log-group:dns",
        CreatorRequestId="a",
    )["ResolverQueryLogConfig"]["Id"]
    rs.associate_resolver_query_log_config(ResolverQueryLogConfigId=cfg, ResourceId=v1)
    # moto rejects CreateQueryLoggingConfig without a us-east-1 log group resource policy.
    monkeypatch.setattr(
        R53Collector,
        "query_logging_configs",
        lambda self: {logged: [{"CloudWatchLogsLogGroupArn": "arn:lg"}]},
    )
    result, status = run_check(DnsQueryLoggingIsDisabled(), session, None)
    assert status is Status.VULNERABLE
    res = {r.details["domain"]: r for r in result.resources}
    assert res["logged.com"].compliant and not res["quiet.com"].compliant
    assert res["on.internal"].compliant
    assert not res["off.internal"].compliant and v2 in res["off.internal"].reason
    assert res["logged.com"].region is None


def test_query_logging_clean(
    session: AccountSession, r53: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    zid = zone(r53, "logged.com")
    monkeypatch.setattr(R53Collector, "query_logging_configs", lambda self: {zid: [{"Id": "x"}]})
    _, status = run_check(DnsQueryLoggingIsDisabled(), session, None)
    assert status is Status.NOT_VULNERABLE


def test_resolver_denied_is_error(
    session: AccountSession, r53: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    zone(r53, "x.internal", vpc())
    deny(monkeypatch, R53Collector, "resolver_query_log_associations", "route53resolver")
    result, status = run_check(DnsQueryLoggingIsDisabled(), session, None)
    assert status is Status.ERROR and not result.resources


# ---------------------------------------------------------------- R53-02


def test_dnssec(session: AccountSession, r53: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    signed = zone(r53, "signed.com")
    zone(r53, "unsigned.com")
    zone(r53, "x.internal", vpc())
    real = R53Collector.dnssec

    def dnssec(self: R53Collector, zid: str) -> dict[str, Any]:
        if zid == signed:
            return {"Status": {"ServeSignature": "SIGNING"}, "KeySigningKeys": [{"Name": "k"}]}
        return real(self, zid)

    monkeypatch.setattr(R53Collector, "dnssec", dnssec)
    result, status = run_check(DnssecSigningDisabled(), session, None)
    assert status is Status.VULNERABLE
    res = {r.details["domain"]: r for r in result.resources}
    assert res["signed.com"].compliant
    assert not res["unsigned.com"].compliant and "NOT_SIGNING" in res["unsigned.com"].reason
    assert "x.internal" not in res and any("private" in n for n in result.notes)


def test_dnssec_only_private_zones(session: AccountSession, r53: Any) -> None:
    zone(r53, "x.internal", vpc())
    _, status = run_check(DnssecSigningDisabled(), session, None)
    assert status is Status.NOT_APPLICABLE


def test_dnssec_clean(session: AccountSession, r53: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    zone(r53, "signed.com")
    monkeypatch.setattr(
        R53Collector, "dnssec", lambda self, z: {"Status": {"ServeSignature": "SIGNING"}}
    )
    _, status = run_check(DnssecSigningDisabled(), session, None)
    assert status is Status.NOT_VULNERABLE


# ---------------------------------------------------------------- R53-04


def test_txt_parsing() -> None:
    assert txt_value('"v=spf1 include:a.com " "-all"') == "v=spf1 include:a.com -all"
    assert txt_value("v=spf1 -all") == "v=spf1 -all"
    recs = [rr("a.com.", "TXT", '"v=spf1 -all"', '"google-site-verification=x"')]
    assert spf_policies(recs, "a.com") == ["v=spf1 -all"]
    assert spf_policies(recs, "b.com") == []


def test_spf(session: AccountSession, r53: Any) -> None:
    good = zone(r53, "good.com")
    records(r53, good, rr("good.com", "TXT", '"v=spf1 include:_spf.example.net ~all"'))
    zone(r53, "none.com")
    sub = zone(r53, "sub.com")
    records(r53, sub, rr("mail.sub.com", "TXT", '"v=spf1 -all"'))
    weak = zone(r53, "weak.com")
    records(r53, weak, rr("weak.com", "TXT", '"v=spf1 +all"'))
    neutral = zone(r53, "neutral.com")
    records(r53, neutral, rr("neutral.com", "TXT", '"v=spf1 a ?all"'))
    two = zone(r53, "two.com")
    records(r53, two, rr("two.com", "TXT", '"v=spf1 -all"', '"v=spf1 a -all"'))
    zone(r53, "x.internal", vpc())
    result, status = run_check(SpfNotInUse(), session, None)
    assert status is Status.VULNERABLE
    res = {r.details["domain"]: r for r in result.resources}
    assert res["good.com"].compliant
    assert {d for d, r in res.items() if not r.compliant} == {
        "none.com",
        "sub.com",
        "weak.com",
        "neutral.com",
        "two.com",
    }
    assert "+all" in res["weak.com"].reason and "permerror" in res["two.com"].reason
    assert "x.internal" not in res


def test_spf_clean(session: AccountSession, r53: Any) -> None:
    good = zone(r53, "good.com")
    records(r53, good, rr("good.com", "TXT", '"v=spf1 -all"'))
    _, status = run_check(SpfNotInUse(), session, None)
    assert status is Status.NOT_VULNERABLE


# ---------------------------------------------------------------- R53-03


def test_dangling(session: AccountSession, r53: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="assets.example.com")
    s3.create_bucket(Bucket="static-files")
    ec2 = boto3.client("ec2", region_name=REGION)
    v = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=v, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{REGION}{z}")[
            "Subnet"
        ]["SubnetId"]
        for i, z in enumerate("ab")
    ]
    lb_dns = boto3.client("elbv2", region_name=REGION).create_load_balancer(
        Name="web", Subnets=subnets
    )["LoadBalancers"][0]["DNSName"]
    monkeypatch.setattr(
        CloudFrontCollector, "distributions", lambda self: [{"DomainName": "d111.cloudfront.net"}]
    )
    zid = zone(r53, "example.com")
    zone(r53, "live.example.com")
    live_ns = r53.get_hosted_zone(Id=zone_id(r53.list_hosted_zones()["HostedZones"][1]["Id"]))[
        "DelegationSet"
    ]["NameServers"]
    records(
        r53,
        zid,
        alias("assets.example.com", "s3-website-us-east-1.amazonaws.com."),
        alias("gone.example.com", "s3-website-us-east-1.amazonaws.com."),
        rr("files.example.com", "CNAME", "static-files.s3.amazonaws.com"),
        rr("old.example.com", "CNAME", "deleted-bucket.s3-website.us-east-1.amazonaws.com"),
        rr("cdn.example.com", "CNAME", "d111.cloudfront.net"),
        rr("cdn2.example.com", "CNAME", "d999.cloudfront.net"),
        alias("www.example.com", f"dualstack.{lb_dns}."),
        rr("api.example.com", "CNAME", "missing-1.us-east-1.elb.amazonaws.com"),
        rr("app.example.com", "CNAME", "myenv.us-east-1.elasticbeanstalk.com"),
        rr("gw.example.com", "CNAME", "d-abc.execute-api.us-east-1.amazonaws.com"),
        rr("ext.example.com", "CNAME", "partner.example.net"),
        rr("live.example.com", "NS", *live_ns),
        rr("lost.example.com", "NS", "ns-1.awsdns-01.org", "ns-2.awsdns-02.com"),
        rr("other.example.com", "NS", "ns1.otherdns.net"),
        rr("host.example.com", "A", "3.5.140.2"),
        rr("lan.example.com", "A", "10.1.2.3"),
    )
    result, status = run_check(DanglingDnsRecordsPresent(), session, None)
    assert status is Status.VULNERABLE
    res = by_name(result)
    vulnerable = {n for n, r in res.items() if not r.compliant}
    assert vulnerable == {
        "gone.example.com A",
        "old.example.com CNAME",
        "cdn2.example.com CNAME",
        "api.example.com CNAME",
        "app.example.com CNAME",
        "lost.example.com NS",
    }
    assert {n for n, r in res.items() if r.compliant} == {
        "assets.example.com A",
        "files.example.com CNAME",
        "cdn.example.com CNAME",
        "www.example.com A",
        "live.example.com NS",
    }
    unverified = result.evidence["unverified_aws_targets"]
    assert [u["target"] for u in unverified] == ["d-abc.execute-api.us-east-1.amazonaws.com"]
    assert [r["ips"] for r in result.evidence["public_ip_records"]] == [["3.5.140.2"]]


def test_dangling_manual_review_when_unverifiable(session: AccountSession, r53: Any) -> None:
    zid = zone(r53, "example.com")
    records(r53, zid, rr("host.example.com", "A", "3.5.140.2"))
    _, status = run_check(DanglingDnsRecordsPresent(), session, None)
    assert status is Status.MANUAL_REVIEW


def test_dangling_clean(session: AccountSession, r53: Any) -> None:
    boto3.client("s3", region_name=REGION).create_bucket(Bucket="static-files")
    zid = zone(r53, "example.com")
    records(
        r53,
        zid,
        rr("files.example.com", "CNAME", "static-files.s3.amazonaws.com"),
        rr("lan.example.com", "A", "10.1.2.3"),
    )
    _, status = run_check(DanglingDnsRecordsPresent(), session, None)
    assert status is Status.NOT_VULNERABLE


def test_dangling_nothing_to_check(session: AccountSession, r53: Any) -> None:
    zone(r53, "example.com")
    _, status = run_check(DanglingDnsRecordsPresent(), session, None)
    assert status is Status.NOT_APPLICABLE


def test_dangling_lookup_denied_is_error(
    session: AccountSession, r53: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    zid = zone(r53, "example.com")
    records(r53, zid, rr("cdn.example.com", "CNAME", "d111.cloudfront.net"))
    deny(monkeypatch, CloudFrontCollector, "distributions", "cloudfront")
    result, status = run_check(DanglingDnsRecordsPresent(), session, None)
    assert status is Status.ERROR and not result.resources


# ---------------------------------------------------------------- shared cases


@pytest.mark.parametrize("check", CHECKS)
def test_no_zones_and_denied(
    session: AccountSession, aws: None, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, None)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, R53Collector, "hosted_zones", "route53")
    _, status = run_check(check(), session, None)
    assert status is Status.ERROR


@pytest.mark.parametrize(
    ("check", "method"),
    [
        (DnsQueryLoggingIsDisabled, "query_logging_configs"),
        (DnssecSigningDisabled, "dnssec"),
        (DanglingDnsRecordsPresent, "record_sets"),
        (SpfNotInUse, "record_sets"),
    ],
)
def test_per_zone_denied(
    session: AccountSession, r53: Any, check: type, method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    zone(r53, "example.com")
    deny(monkeypatch, R53Collector, method, "route53")
    result, status = run_check(check(), session, None)
    assert status is Status.ERROR and not result.resources
