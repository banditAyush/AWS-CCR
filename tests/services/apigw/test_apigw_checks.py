"""APIGW-01..APIGW-06 from fixture APIs and stages."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.apigw.checks.api_cache_encryption_disabled import (
    ApiCacheEncryptionDisabled as Cache,
)
from awsccr.services.apigw.checks.api_gateway_access_logging_disabled_v2 import (
    ApiGatewayAccessLoggingDisabledV2 as AccessLogs,
)
from awsccr.services.apigw.checks.api_gateway_access_unrestricted import (
    ApiGatewayAccessUnrestricted as Unrestricted,
)
from awsccr.services.apigw.checks.api_gateway_ssl_client_certs_expired import (
    ApiGatewaySslClientCertsExpired as Certs,
)
from awsccr.services.apigw.checks.aws_waf_not_in_use import AwsWafNotInUse as Waf
from awsccr.services.apigw.checks.cloudwatch_logging_disabled import (
    CloudwatchLoggingDisabled as ExecLogs,
)
from awsccr.services.apigw.collector import ApiGatewayCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ALL_CHECKS = [Waf, ExecLogs, Cache, Unrestricted, AccessLogs, Certs]
PUBLIC_POLICY = (
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",'
    '"Action":"execute-api:Invoke","Resource":"*"}]}'
)
SCOPED_POLICY = (
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",'
    '"Action":"execute-api:Invoke","Resource":"*","Condition":{"IpAddress":'
    '{"aws:SourceIp":"203.0.113.0/24"}}}]}'
)


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def install(
        apis: list[dict[str, Any]],
        stages: dict[str, list[dict[str, Any]]],
        v2: list[dict[str, Any]] | None = None,
        v2_stages: dict[str, list[dict[str, Any]]] | None = None,
        certs: list[dict[str, Any]] | None = None,
    ) -> None:
        monkeypatch.setattr(ApiGatewayCollector, "rest_apis", lambda self: apis)
        monkeypatch.setattr(ApiGatewayCollector, "stages", lambda self, i: stages.get(i, []))
        monkeypatch.setattr(ApiGatewayCollector, "v2_apis", lambda self: v2 or [])
        monkeypatch.setattr(
            ApiGatewayCollector, "v2_stages", lambda self, i: (v2_stages or {}).get(i, [])
        )
        monkeypatch.setattr(ApiGatewayCollector, "client_certificates", lambda self: certs or [])

    return install


def rest(aid: str, types: list[str] | None = None, policy: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": aid,
        "name": aid,
        "endpointConfiguration": {"types": types or ["REGIONAL"]},
    }
    if policy:
        out["policy"] = policy
    return out


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_stage_settings(session: AccountSession, api: Any) -> None:
    good = {
        "stageName": "good",
        "webAclArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/w/1",
        "cacheClusterEnabled": True,
        "methodSettings": {"*/*": {"loggingLevel": "INFO", "cacheDataEncrypted": True}},
        "accessLogSettings": {"destinationArn": "arn:aws:logs:x"},
    }
    bad = {"stageName": "bad", "cacheClusterEnabled": True, "methodSettings": {"*/*": {}}}
    nocache = {"stageName": "nocache"}
    api([rest("a")], {"a": [good, bad, nocache]})
    w, e, c, a = (
        by_name(run_check(k(), session, REGION)[0]) for k in (Waf, ExecLogs, Cache, AccessLogs)
    )
    assert w["a/good"].compliant and not w["a/bad"].compliant
    assert e["a/good"].compliant and not e["a/bad"].compliant
    assert c["a/good"].compliant and not c["a/bad"].compliant and "a/nocache" not in c
    assert a["a/good"].compliant and a["a/bad"].details["rating_condition"] == "Public endpoint"


def test_v2_access_logging(session: AccountSession, api: Any) -> None:
    api(
        [],
        {},
        v2=[{"ApiId": "h1", "Name": "http", "ProtocolType": "HTTP"}],
        v2_stages={
            "h1": [
                {"StageName": "$default"},
                {"StageName": "prod", "AccessLogSettings": {"DestinationArn": "arn:logs"}},
            ]
        },
    )
    result, status = run_check(AccessLogs(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["http/$default"].compliant and res["http/prod"].compliant
    assert res["http/prod"].resource_type == "apigatewayv2-stage"


def test_unrestricted(session: AccountSession, api: Any) -> None:
    api(
        [
            rest("open-nopolicy"),
            rest("open-star", policy=PUBLIC_POLICY),
            rest("scoped", policy=SCOPED_POLICY),
            rest("private", types=["PRIVATE"]),
        ],
        {},
    )
    result, status = run_check(Unrestricted(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["open-nopolicy"].compliant and not res["open-star"].compliant
    assert res["scoped"].compliant and res["private"].compliant


def test_unrestricted_clean_is_manual_review(session: AccountSession, api: Any) -> None:
    api([rest("private", types=["PRIVATE"])], {})
    _, status = run_check(Unrestricted(), session, REGION)
    assert status is Status.MANUAL_REVIEW


def test_client_certs(session: AccountSession, api: Any) -> None:
    now = datetime.now(UTC)
    api(
        [],
        {},
        certs=[
            {"clientCertificateId": "old", "expirationDate": now - timedelta(days=3)},
            {"clientCertificateId": "new", "expirationDate": now + timedelta(days=300)},
        ],
    )
    result, status = run_check(Certs(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["old"].compliant and res["new"].compliant


def test_all_clean(session: AccountSession, api: Any) -> None:
    good = {
        "stageName": "good",
        "webAclArn": "arn:aws:wafv2:us-east-1:1:regional/webacl/w/1",
        "methodSettings": {"*/*": {"loggingLevel": "ERROR"}},
        "accessLogSettings": {"destinationArn": "arn:aws:logs:x"},
    }
    api(
        [rest("a", policy=SCOPED_POLICY)],
        {"a": [good]},
        certs=[
            {"clientCertificateId": "new", "expirationDate": datetime.now(UTC) + timedelta(days=9)}
        ],
    )
    for check in (Waf, ExecLogs, AccessLogs, Certs):
        assert run_check(check(), session, REGION)[1] is Status.NOT_VULNERABLE, check.id


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_nothing(session: AccountSession, check: type, api: Any) -> None:
    api([], {})
    _, status = run_check(check(), session, REGION)
    assert status is (Status.MANUAL_REVIEW if check is Unrestricted else Status.NOT_APPLICABLE)


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    for method in ("rest_apis", "v2_apis", "client_certificates"):
        deny(monkeypatch, ApiGatewayCollector, method, "apigateway")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
