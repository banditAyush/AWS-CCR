"""WAF-03: WAF Classic web ACLs still in use (moto has no WAF Classic: fixtures, D-072)."""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.waf.checks.wafv2_is_not_in_use import Wafv2IsNotInUse
from awsccr.services.waf.collector import (
    WafClassicGlobalCollector,
    WafClassicRegionalCollector,
)
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
ACLS = [{"WebACLId": "acl-1", "Name": "legacy"}, {"WebACLId": "acl-2", "Name": "orphan"}]


def regional(monkeypatch: pytest.MonkeyPatch, acls: list[dict[str, Any]]) -> None:
    monkeypatch.setattr(WafClassicRegionalCollector, "web_acls", lambda self: acls)
    monkeypatch.setattr(
        WafClassicRegionalCollector,
        "resources_for_acl",
        lambda self, acl_id: ["arn:alb/x"] if acl_id == "acl-1" else [],
    )


def test_regional_classic_acls(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    regional(monkeypatch, ACLS)
    result, status = run_check(Wafv2IsNotInUse(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert "protects 1 resource" in res["acl-1"].reason
    assert res["acl-1"].details["protected_resources"] == ["arn:alb/x"]
    assert "no associated resources" in res["acl-2"].reason
    assert res["acl-1"].name == "legacy (acl-1)"


def test_regional_none(session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    regional(monkeypatch, [])
    result, status = run_check(Wafv2IsNotInUse(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    assert any("WAF-01" in n for n in result.notes)


def test_regional_denied(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, WafClassicRegionalCollector, "web_acls", "waf-regional")
    _, status = run_check(Wafv2IsNotInUse(), session, REGION)
    assert status is Status.ERROR


def test_regional_associations_denied_still_flags(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    regional(monkeypatch, ACLS[:1])
    deny(monkeypatch, WafClassicRegionalCollector, "resources_for_acl", "waf-regional")
    result, status = run_check(Wafv2IsNotInUse(), session, REGION)
    assert status is Status.VULNERABLE and result.errors
    assert "could not be read" in by_id(result)["acl-1"].reason


def test_global_matches_distributions(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(WafClassicGlobalCollector, "web_acls", lambda self: ACLS)
    dists = [
        {"Id": "D1", "ARN": "arn:cf/D1", "WebACLId": "acl-1"},
        {"Id": "D2", "ARN": "arn:cf/D2", "WebACLId": "arn:aws:wafv2:us-east-1:x:global/v2"},
        {"Id": "D3", "ARN": "arn:cf/D3", "WebACLId": ""},
    ]
    monkeypatch.setattr(CloudFrontCollector, "distributions", lambda self: dists)
    result, status = run_check(Wafv2IsNotInUse(), session, None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["acl-1"].details["protected_resources"] == ["arn:cf/D1"]
    assert res["acl-2"].details["protected_resources"] == []
    assert res["acl-1"].resource_type == "waf-classic-web-acl-global"


def test_global_none_and_denied(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(WafClassicGlobalCollector, "web_acls", lambda self: [])
    _, status = run_check(Wafv2IsNotInUse(), session, None)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, WafClassicGlobalCollector, "web_acls", "waf")
    _, status = run_check(Wafv2IsNotInUse(), session, None)
    assert status is Status.ERROR
