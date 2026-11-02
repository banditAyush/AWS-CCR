"""AWS Organizations account enumeration for organization targets (D-078).

Read-only: ``organizations:DescribeOrganization`` and ``ListAccounts`` from the
org-reader session (management or delegated-administrator account), always in
the home region. Account e-mail addresses are never kept (privacy): only IDs,
names and states.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from awsccr.core import aws_helpers
from awsccr.core.aws_helpers import AccessDenied, AwsCallError
from awsccr.core.config import OrganizationSource
from awsccr.core.session import AccountSession

ACTIVE = "ACTIVE"
NOT_IN_ORG_CODES = frozenset({"AWSOrganizationsNotInUseException"})


class OrganizationError(Exception):
    """The org reader cannot enumerate the organization. ``error_type`` names why."""

    def __init__(self, error_type: str, message: str) -> None:
        self.error_type = error_type
        self.message = message
        super().__init__(message)


@dataclass(frozen=True)
class OrgAccount:
    id: str
    name: str
    status: str


@dataclass(frozen=True)
class SkippedAccount:
    id: str
    name: str
    reason: str


@dataclass
class OrgListing:
    """The accounts an organization target expands to."""

    organization_id: str
    management_account_id: str
    reader_account_id: str
    selected: list[OrgAccount] = field(default_factory=list)
    skipped: list[SkippedAccount] = field(default_factory=list)
    # include_accounts IDs that are not in the organization (reported as failures).
    missing: list[str] = field(default_factory=list)


def _org_error(exc: AwsCallError) -> OrganizationError:
    if exc.code in NOT_IN_ORG_CODES:
        return OrganizationError(
            "NotInOrganization",
            "the org-reader account is not in an AWS Organization "
            f"(organizations:{exc.operation} {exc.code})",
        )
    if isinstance(exc, AccessDenied):
        return OrganizationError(
            "OrganizationAccessDenied",
            "the org-reader identity cannot list the organization's accounts: this account is "
            "not the management or delegated-admin account, or its policy lacks "
            f"organizations:{exc.operation} ({exc.code})",
        )
    return OrganizationError(exc.error_type, str(exc))


def describe_organization(session: AccountSession) -> dict[str, Any]:
    """The organization the reader belongs to (raises ``OrganizationError``)."""
    try:
        resp = aws_helpers.call(session.client("organizations"), "describe_organization")
    except AwsCallError as exc:
        raise _org_error(exc) from exc
    org: dict[str, Any] = resp.get("Organization") or {}
    return org


def list_accounts(session: AccountSession) -> list[OrgAccount]:
    """Every account in the organization, any state (raises ``OrganizationError``)."""
    try:
        raw = aws_helpers.paginate(session.client("organizations"), "list_accounts", "Accounts")
    except AwsCallError as exc:
        raise _org_error(exc) from exc
    accounts = [
        OrgAccount(
            id=str(a["Id"]),
            name=str(a.get("Name") or a["Id"]),
            # ``State`` replaces the deprecated ``Status``; read either.
            status=str(a.get("State") or a.get("Status") or "UNKNOWN").upper(),
        )
        for a in raw
    ]
    return sorted(accounts, key=lambda a: a.id)


def enumerate_organization(session: AccountSession, org: OrganizationSource) -> OrgListing:
    """Apply state and include/exclude rules to the organization's accounts.

    Only ACTIVE accounts are selected; others are skipped with the reason.
    ``include_accounts`` limits the selection (IDs not found are listed in
    ``missing``), ``exclude_accounts`` removes accounts, and the reader's own
    account is selected only when ``include_management`` is true.
    """
    info = describe_organization(session)
    accounts = list_accounts(session)
    reader_id = session.account_id
    listing = OrgListing(
        organization_id=str(info.get("Id") or ""),
        management_account_id=str(info.get("MasterAccountId") or ""),
        reader_account_id=reader_id,
    )
    include = set(org.include_accounts)
    exclude = set(org.exclude_accounts)
    known = {a.id for a in accounts}
    listing.missing = sorted(include - known)
    for account in accounts:
        reason = ""
        if include and account.id not in include:
            reason = "not in include_accounts"
        elif account.id in exclude:
            reason = "in exclude_accounts"
        elif account.id == reader_id and not org.include_management:
            reason = "org-reader account (include_management is false)"
        elif account.status != ACTIVE:
            reason = f"account state is {account.status}"
        if reason:
            listing.skipped.append(SkippedAccount(account.id, account.name, reason))
        else:
            listing.selected.append(account)
    return listing
