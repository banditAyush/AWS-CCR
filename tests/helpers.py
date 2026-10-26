"""Test helpers: synthetic catalog entries and contexts."""

from __future__ import annotations

from awsccr.core.base_check import CheckContext
from awsccr.core.catalog import CatalogEntry, RatingOption, default_catalog
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckResult, Resource, Scope, Status
from awsccr.core.session import AccountSession
from awsccr.core.status import aggregate


def make_entry(
    check_id: str = "EC2-04",
    *,
    scope: Scope = Scope.REGIONAL,
    automation: str = "automated",
    report: bool = True,
    severity: str = "Low",
    ratings: tuple[RatingOption, ...] = (RatingOption(None, "Low", "Low", "Low"),),
    module_name: str = "imdsv2_not_enabled",
    service: str = "EC2",
    prefix: str = "EC2",
) -> CatalogEntry:
    return CatalogEntry(
        check_id=check_id,
        service=service,
        service_prefix=prefix,
        scope=scope,
        title=f"Title {check_id}",
        module_name=module_name,
        severity=severity,
        rating_rows=ratings,
        automation=automation,
        report=report,
        remarks="",
        cis_reference="",
        owner_check_id="",
        source_row=3,
        retired=False,
    )


def make_ctx(
    session: AccountSession,
    check_id: str,
    region: str | None = "us-east-1",
    config: ChecksConfig | None = None,
) -> CheckContext:
    """A context for a real catalog entry."""
    return CheckContext(
        session=session,
        entry=default_catalog().get(check_id),
        region=region,
        config=config or ChecksConfig(),
        collectors=CollectorCache(),
    )


def run_check(
    check: object,
    session: AccountSession,
    region: str | None = "us-east-1",
    config: ChecksConfig | None = None,
) -> tuple[CheckResult, Status]:
    """Run a real check through the runner's task wrapper; return (result, status)."""
    from awsccr.core.base_check import Check
    from awsccr.core.registry import RegisteredCheck
    from awsccr.core.runner import AccountTarget, Task, run_task

    assert isinstance(check, Check)
    entry = default_catalog().get(check.id)
    task = Task(
        RegisteredCheck(check=check, entry=entry, module="test"),
        AccountTarget(session, [region] if region else []),
        region,
    )
    result = run_task(task, config or ChecksConfig(), CollectorCache())
    return result, aggregate([result], entry.automation)[0]


def deny(monkeypatch: object, cls: type, method: str, service: str = "ec2") -> None:
    """Make a collector method raise AccessDenied."""
    import pytest

    from awsccr.core.aws_helpers import AccessDenied

    assert isinstance(monkeypatch, pytest.MonkeyPatch)

    def denied(*args: object, **kwargs: object) -> object:
        raise AccessDenied(service, method, "AccessDenied", "not authorized")

    monkeypatch.setattr(cls, method, denied)


def by_id(result: CheckResult) -> dict[str, Resource]:
    return {r.id: r for r in result.resources}
