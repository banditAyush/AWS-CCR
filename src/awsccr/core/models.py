"""Result models shared by checks, the runner and the writers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    VULNERABLE = "VULNERABLE"
    NOT_VULNERABLE = "NOT_VULNERABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    ERROR = "ERROR"


class Scope(StrEnum):
    GLOBAL = "global"
    REGIONAL = "regional"


@dataclass
class Resource:
    """One evaluated resource. ``compliant=False`` means it is vulnerable."""

    resource_type: str
    name: str
    id: str
    account_id: str
    region: str | None
    compliant: bool
    reason: str = ""
    arn: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    # Set by post-process steps only (D-074); omitted from output when unset.
    severity: str | None = None
    severity_source: str | None = None
    mute: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "resource_type": self.resource_type,
            "resource_name": self.name,
            "resource_id": self.id,
            "resource_arn": self.arn,
            "account_id": self.account_id,
            "region": self.region,
            "compliant": self.compliant,
            "reason": self.reason,
            "details": self.details,
        }
        if self.severity is not None:
            data["severity"] = self.severity
            data["severity_source"] = self.severity_source
        if self.mute is not None:
            data["mute"] = self.mute
        return data


@dataclass
class CheckError:
    """A failed API call or check exception, safe to write to output."""

    error_type: str
    message: str
    account_id: str = ""
    region: str | None = None
    service: str = ""
    operation: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "error_type": self.error_type,
            "message": self.message,
            "account_id": self.account_id,
            "region": self.region,
            "service": self.service,
            "operation": self.operation,
        }


@dataclass
class CheckResult:
    """The outcome of one check for one (account, region) task.

    ``status`` is normally left ``None`` and derived by the runner from the
    resources and errors (see ``core.status.aggregate``). A check sets it
    explicitly only for ``NOT_APPLICABLE`` (with a note saying why) or
    ``MANUAL_REVIEW``.
    """

    check_id: str
    status: Status | None = None
    resources: list[Resource] = field(default_factory=list)
    errors: list[CheckError] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    account_id: str = ""
    region: str | None = None

    @property
    def vulnerable_resources(self) -> list[Resource]:
        return [r for r in self.resources if not r.compliant]

    def add(self, resource: Resource) -> Resource:
        self.resources.append(resource)
        return resource

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)
