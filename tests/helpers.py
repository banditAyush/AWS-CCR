"""Test helpers: synthetic catalog entries and contexts."""

from __future__ import annotations

from awsccr.core.base_check import CheckContext
from awsccr.core.catalog import CatalogEntry, RatingOption, default_catalog
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.models import Scope
from awsccr.core.session import AccountSession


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
