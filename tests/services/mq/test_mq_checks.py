"""MQ-01..MQ-04 from fixture brokers."""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.mq.checks.broker_publicly_accessible import BrokerPubliclyAccessible as Public
from awsccr.services.mq.checks.mq_log_exports_disabled import MqLogExportsDisabled as Logs
from awsccr.services.mq.checks.outdated_broker_engine_version_in_use import (
    OutdatedBrokerEngineVersionInUse as Outdated,
)
from awsccr.services.mq.checks.version_upgrade_disabled import VersionUpgradeDisabled as Upgrade
from awsccr.services.mq.collector import MqCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ALL_CHECKS = [Upgrade, Outdated, Logs, Public]


def broker(bid: str, engine: str = "ActiveMQ", version: str = "5.18", **kw: Any) -> dict[str, Any]:
    return {
        "BrokerId": bid,
        "BrokerName": bid,
        "BrokerArn": f"arn:aws:mq:us-east-1:123456789012:broker:{bid}",
        "EngineType": engine,
        "EngineVersion": version,
        "AutoMinorVersionUpgrade": True,
        "PubliclyAccessible": False,
        "Logs": {"General": True, "Audit": True},
        **kw,
    }


@pytest.fixture
def brokers(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def install(items: list[dict[str, Any]]) -> None:
        monkeypatch.setattr(MqCollector, "brokers", lambda self: items)
        offered = {"ACTIVEMQ": ["5.17.6", "5.18"], "RABBITMQ": ["3.13", "4.2"]}
        monkeypatch.setattr(MqCollector, "engine_versions", lambda self, e: offered[e.upper()])

    return install


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_findings(session: AccountSession, brokers: Any) -> None:
    brokers(
        [
            broker("good"),
            broker(
                "bad",
                AutoMinorVersionUpgrade=False,
                PubliclyAccessible=True,
                EngineVersion="5.17.6",
                Logs={"General": True, "Audit": False},
            ),
            broker("rabbit", engine="RabbitMQ", version="3.13", Logs={"General": True}),
            broker("ancient", version="5.15.0"),
        ]
    )
    results = {k.id: by_name(run_check(k(), session, REGION)[0]) for k in ALL_CHECKS}
    assert results["MQ-01"]["good"].compliant and not results["MQ-01"]["bad"].compliant
    assert not results["MQ-02"]["bad"].compliant and "5.18" in results["MQ-02"]["bad"].reason
    assert (
        not results["MQ-02"]["ancient"].compliant
        and "no longer" in results["MQ-02"]["ancient"].reason
    )
    assert not results["MQ-02"]["rabbit"].compliant and results["MQ-02"]["good"].compliant
    assert not results["MQ-03"]["bad"].compliant and results["MQ-03"]["rabbit"].compliant
    assert not results["MQ-04"]["bad"].compliant and results["MQ-04"]["good"].compliant


def test_clean(session: AccountSession, brokers: Any) -> None:
    brokers([broker("good")])
    for check in ALL_CHECKS:
        assert run_check(check(), session, REGION)[1] is Status.NOT_VULNERABLE, check.id


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_none_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, MqCollector, "brokers", "mq")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
