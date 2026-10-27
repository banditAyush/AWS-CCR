"""CF-01..CF-07 from fixture distributions (moto's ListDistributions omits fields)."""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.cf.checks.cloudfront_logging_disabled import (
    CloudfrontLoggingDisabled as Logging,
)
from awsccr.services.cf.checks.cloudfront_security_policy_using_insecure_ssl_tls import (
    CloudfrontSecurityPolicyUsingInsecureSslTls as ViewerTls,
)
from awsccr.services.cf.checks.cloudfront_viewer_security_policy_allows_http import (
    CloudfrontViewerSecurityPolicyAllowsHttp as AllowsHttp,
)
from awsccr.services.cf.checks.distribution_not_integrated_with_waf import (
    DistributionNotIntegratedWithWaf as Waf,
)
from awsccr.services.cf.checks.field_level_encryption_disabled import (
    FieldLevelEncryptionDisabled as Fle,
)
from awsccr.services.cf.checks.insecure_origin_ssl_protocols_in_use import (
    InsecureOriginSslProtocolsInUse as OriginTls,
)
from awsccr.services.cf.checks.s3_origin_oai_oac_disabled import S3OriginOaiOacDisabled as Oac
from awsccr.services.cf.collector import CloudFrontCollector
from tests.helpers import deny, run_check

ALL_CHECKS = [OriginTls, Waf, Logging, ViewerTls, AllowsHttp, Oac, Fle]


def dist(did: str, **kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "Id": did,
        "ARN": f"arn:aws:cloudfront::123456789012:distribution/{did}",
        "DomainName": f"{did.lower()}.cloudfront.net",
        "Enabled": True,
        "Origins": {"Items": []},
        "DefaultCacheBehavior": {
            "ViewerProtocolPolicy": "redirect-to-https",
            "AllowedMethods": {"Items": ["GET", "HEAD"]},
        },
        "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"},
        "WebACLId": "",
    }
    base.update(kw)
    return base


def custom_origin(oid: str, protos: list[str]) -> dict[str, Any]:
    return {
        "Id": oid,
        "DomainName": f"{oid}.example.com",
        "CustomOriginConfig": {
            "OriginProtocolPolicy": "https-only",
            "OriginSslProtocols": {"Items": protos},
        },
    }


@pytest.fixture
def dists(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def install(
        items: list[dict[str, Any]],
        logging: dict[str, bool] | None = None,
        v2: set[str] | None = None,
    ) -> None:
        monkeypatch.setattr(CloudFrontCollector, "distributions", lambda self: items)
        monkeypatch.setattr(
            CloudFrontCollector,
            "distribution_config",
            lambda self, i: {
                "Logging": {
                    "Enabled": (logging or {}).get(i, False),
                    "Bucket": "logs.s3.amazonaws.com",
                }
            },
        )
        monkeypatch.setattr(CloudFrontCollector, "log_delivery_resources", lambda self: v2 or set())

    return install


def by_id(result: Any) -> dict[str, Any]:
    return {r.name.split(" ")[0]: r for r in result.resources}


def run(check: type, session: AccountSession) -> tuple[Any, Status]:
    return run_check(check(), session, region=None)


def test_origin_tls(session: AccountSession, dists: Any) -> None:
    dists(
        [
            dist("OLD", Origins={"Items": [custom_origin("o1", ["TLSv1", "TLSv1.2"])]}),
            dist("NEW", Origins={"Items": [custom_origin("o2", ["TLSv1.2"])]}),
            dist(
                "S3ONLY",
                Origins={
                    "Items": [
                        {
                            "Id": "s",
                            "DomainName": "b.s3.amazonaws.com",
                            "S3OriginConfig": {"OriginAccessIdentity": ""},
                        }
                    ]
                },
            ),
        ]
    )
    result, status = run(OriginTls, session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["OLD"].compliant and "TLSv1" in res["OLD"].reason
    assert res["NEW"].compliant and "S3ONLY" not in res


def test_waf_logging_viewer_http(session: AccountSession, dists: Any) -> None:
    secure = dist("SEC", WebACLId="arn:aws:wafv2:us-east-1:123456789012:global/webacl/a/1")
    loose = dist(
        "LOOSE",
        ViewerCertificate={"CloudFrontDefaultCertificate": True, "MinimumProtocolVersion": "TLSv1"},
        DefaultCacheBehavior={"ViewerProtocolPolicy": "allow-all"},
    )
    old_tls = dist("OLDTLS", ViewerCertificate={"MinimumProtocolVersion": "TLSv1.1_2016"})
    dists([secure, loose, old_tls], logging={"SEC": True}, v2={old_tls["ARN"]})
    w = by_id(run(Waf, session)[0])
    lg = by_id(run(Logging, session)[0])
    vt = by_id(run(ViewerTls, session)[0])
    http = by_id(run(AllowsHttp, session)[0])
    assert w["SEC"].compliant and not w["LOOSE"].compliant
    assert lg["SEC"].compliant and lg["OLDTLS"].compliant and not lg["LOOSE"].compliant
    assert lg["OLDTLS"].details["standard_logging_v2"]
    assert vt["SEC"].compliant and not vt["LOOSE"].compliant and not vt["OLDTLS"].compliant
    assert not http["LOOSE"].compliant and http["SEC"].compliant


def test_s3_origin_access(session: AccountSession, dists: Any) -> None:
    dists(
        [
            dist(
                "OAC",
                Origins={
                    "Items": [
                        {
                            "Id": "a",
                            "DomainName": "b.s3.us-east-1.amazonaws.com",
                            "OriginAccessControlId": "E2OAC",
                            "S3OriginConfig": {"OriginAccessIdentity": ""},
                        }
                    ]
                },
            ),
            dist(
                "OPEN",
                Origins={
                    "Items": [
                        {
                            "Id": "b",
                            "DomainName": "c.s3.amazonaws.com",
                            "S3OriginConfig": {"OriginAccessIdentity": ""},
                        }
                    ]
                },
            ),
            dist(
                "SITE",
                Origins={
                    "Items": [
                        {
                            "Id": "w",
                            "DomainName": "d.s3-website-us-east-1.amazonaws.com",
                            "CustomOriginConfig": {},
                        }
                    ]
                },
            ),
            dist("CUSTOM", Origins={"Items": [custom_origin("x", ["TLSv1.2"])]}),
        ]
    )
    result, status = run(Oac, session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["OAC"].compliant and not res["OPEN"].compliant and not res["SITE"].compliant
    assert "CUSTOM" not in res


def test_field_level_encryption_partial(session: AccountSession, dists: Any) -> None:
    post = {
        "ViewerProtocolPolicy": "https-only",
        "AllowedMethods": {"Items": ["GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS", "DELETE"]},
    }
    dists(
        [
            dist("POST", DefaultCacheBehavior=post),
            dist("FLE", DefaultCacheBehavior={**post, "FieldLevelEncryptionId": "fle-1"}),
            dist("READ"),
        ]
    )
    result, status = run(Fle, session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["POST"].compliant and res["FLE"].compliant and res["READ"].compliant


def test_field_level_encryption_clean_is_manual_review(session: AccountSession, dists: Any) -> None:
    dists([dist("READ")])
    _, status = run(Fle, session)
    assert status is Status.MANUAL_REVIEW


def test_all_clean(session: AccountSession, dists: Any) -> None:
    good = dist("GOOD", WebACLId="arn:waf", Origins={"Items": [custom_origin("o", ["TLSv1.2"])]})
    dists([good], logging={"GOOD": True})
    for check in (OriginTls, Waf, Logging, ViewerTls, AllowsHttp):
        assert run(check, session)[1] is Status.NOT_VULNERABLE, check.id


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_distributions(session: AccountSession, check: type, dists: Any) -> None:
    dists([])
    _, status = run(check, session)
    assert status is (Status.MANUAL_REVIEW if check is Fle else Status.NOT_APPLICABLE)


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    deny(monkeypatch, CloudFrontCollector, "distributions", "cloudfront")
    _, status = run(check, session)
    assert status is Status.ERROR


def test_logging_config_denied_is_error(
    session: AccountSession, dists: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    dists([dist("A")])
    deny(monkeypatch, CloudFrontCollector, "distribution_config", "cloudfront")
    result, status = run(Logging, session)
    assert status is Status.ERROR and not result.resources
