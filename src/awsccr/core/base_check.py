"""The check contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, TypeVar

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.catalog import CatalogEntry
from awsccr.core.collector import Collector, CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckResult, Resource, Scope
from awsccr.core.session import AccountSession

C = TypeVar("C", bound=Collector)


@dataclass
class CheckContext:
    """Everything a check needs for one (account, region) task."""

    session: AccountSession
    entry: CatalogEntry
    region: str | None  # None for global checks and global passes
    config: ChecksConfig = field(default_factory=ChecksConfig)
    collectors: CollectorCache = field(default_factory=CollectorCache)

    @property
    def account_id(self) -> str:
        return self.session.account_id

    @property
    def home_region(self) -> str:
        return self.session.home_region

    @property
    def api_region(self) -> str:
        """Region for API endpoints: the task region, or the global home region."""
        return self.region or self.session.home_region

    def collector(self, cls: type[C], region: str | None = None) -> C:
        return self.collectors.get(cls, self.session, region or self.api_region)

    def threshold(self, name: str, default: Any) -> Any:
        return self.config.threshold(name, default)

    def result(self) -> CheckResult:
        return CheckResult(
            check_id=self.entry.check_id, account_id=self.account_id, region=self.region
        )

    def resource(
        self,
        resource_type: str,
        *,
        name: str,
        id: str,
        compliant: bool,
        reason: str = "",
        arn: str = "",
        region: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> Resource:
        """Build a resource stamped with this task's account and region."""
        return Resource(
            resource_type=resource_type,
            name=name,
            id=id,
            arn=arn,
            account_id=self.account_id,
            region=region if region is not None else self.region,
            compliant=compliant,
            reason=reason,
            details=details or {},
        )

    @property
    def partition(self) -> str:
        return self.session.boto_session.get_partition_for_region(self.api_region)

    def arn(self, service: str, resource: str, *, account: bool = True) -> str:
        """Build an ARN in this task's partition and API region."""
        acct = self.account_id if account else ""
        return f"arn:{self.partition}:{service}:{self.api_region}:{acct}:{resource}"

    def record_error(self, result: CheckResult, exc: AwsCallError) -> None:
        result.errors.append(exc.to_check_error(self.account_id, self.region))

    def add_evidence(self, result: CheckResult, key: str, fn: Callable[[], Any]) -> None:
        """Attach supporting evidence that does not decide the outcome.

        A failed evidence call is recorded as unavailable with a note rather
        than an error, because the check's decision does not depend on it
        (D-026). Calls that decide the outcome must not use this helper.
        """
        try:
            result.evidence[key] = fn()
        except AwsCallError as exc:
            result.evidence[key] = {"unavailable": exc.error_type, "operation": exc.operation}
            result.note(f"Evidence '{key}' unavailable ({exc.error_type} on {exc.operation}).")


class Check(ABC):
    """Base class for one catalog check.

    Set ``id`` to the catalog ID. Title, severity, scope, automation and the
    report flag all come from the catalog entry, never from the class.
    ``scope`` may be set only when the check must differ from the catalog
    (the catalog normally carries the override). ``global_pass`` adds one
    extra task per account with ``region=None`` to a regional check (D-005).
    """

    id: ClassVar[str]
    scope: ClassVar[Scope | None] = None
    global_pass: ClassVar[bool] = False

    def effective_scope(self, entry: CatalogEntry) -> Scope:
        return self.scope or entry.scope

    @abstractmethod
    def run(self, ctx: CheckContext) -> CheckResult:
        """Evaluate one (account, region) task and return its result."""
