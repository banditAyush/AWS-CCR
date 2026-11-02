"""AWS Organizations enumeration and organization target config (D-078)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core import aws_helpers
from awsccr.core.aws_helpers import AccessDenied
from awsccr.core.config import OrganizationSource, Settings, Target
from awsccr.core.org import (
    OrganizationError,
    enumerate_organization,
    list_accounts,
)
from awsccr.core.session import AccountSession

BASE = {"profile": "p", "member_role_name": "R"}
UNKNOWN_ID = "9" * 12  # built at runtime: not a literal account ID


def make_org(names: tuple[str, ...] = ("dev", "prod")) -> dict[str, str]:
    """Create a moto organization; returns account name -> id (incl. the management account)."""
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    for name in names:
        org.create_account(AccountName=name, Email=f"{name}@example.com")
    return {a["Name"]: a["Id"] for a in org.list_accounts()["Accounts"]}


def source(**kw: Any) -> OrganizationSource:
    return OrganizationSource.from_dict({"profile": "mgmt", "member_role_name": "Audit", **kw})


def test_list_accounts_names_ids_no_email(session: AccountSession) -> None:
    ids = make_org()
    accounts = list_accounts(session)
    assert {a.name: a.id for a in accounts} == ids
    assert all(a.status == "ACTIVE" for a in accounts)
    assert not any(hasattr(a, "email") for a in accounts)
    assert "example.com" not in repr(accounts)


def test_enumerate_selects_active_and_reader(session: AccountSession) -> None:
    ids = make_org()
    listing = enumerate_organization(session, source())
    assert listing.reader_account_id == session.account_id
    assert listing.management_account_id == session.account_id
    assert sorted(a.id for a in listing.selected) == sorted(ids.values())
    assert listing.skipped == [] and listing.missing == []


def test_suspended_account_skipped_with_reason(session: AccountSession) -> None:
    ids = make_org()
    boto3.client("organizations", region_name="us-east-1").close_account(AccountId=ids["dev"])
    listing = enumerate_organization(session, source())
    assert ids["dev"] not in {a.id for a in listing.selected}
    [skipped] = listing.skipped
    assert (skipped.id, skipped.name) == (ids["dev"], "dev")
    assert "SUSPENDED" in skipped.reason


def test_include_exclude_and_missing(session: AccountSession) -> None:
    ids = make_org()
    listing = enumerate_organization(
        session, source(include_accounts=[ids["dev"], ids["prod"], UNKNOWN_ID])
    )
    assert sorted(a.id for a in listing.selected) == sorted([ids["dev"], ids["prod"]])
    assert listing.missing == [UNKNOWN_ID]
    assert {s.reason for s in listing.skipped} == {"not in include_accounts"}

    listing = enumerate_organization(session, source(exclude_accounts=[ids["prod"]]))
    assert ids["prod"] not in {a.id for a in listing.selected}
    assert [s.reason for s in listing.skipped] == ["in exclude_accounts"]


def test_include_management_false(session: AccountSession) -> None:
    make_org()
    listing = enumerate_organization(session, source(include_management=False))
    assert session.account_id not in {a.id for a in listing.selected}
    assert any("include_management" in s.reason for s in listing.skipped)


def test_not_in_organization(session: AccountSession) -> None:
    with pytest.raises(OrganizationError) as err:
        enumerate_organization(session, source())
    assert err.value.error_type == "NotInOrganization"


def test_access_denied_is_clear(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    def denied(client: object, method: str, **kw: object) -> dict[str, object]:
        raise AccessDenied("organizations", "DescribeOrganization", "AccessDeniedException", "no")

    monkeypatch.setattr(aws_helpers, "call", denied)
    with pytest.raises(OrganizationError) as err:
        enumerate_organization(session, source())
    assert err.value.error_type == "OrganizationAccessDenied"
    assert "not the management or delegated-admin account" in err.value.message


def test_org_operations_are_read_only() -> None:
    assert aws_helpers.is_read_only("ListAccounts")
    assert aws_helpers.is_read_only("DescribeOrganization")


# ------------------------------------------------------------------ config


def test_org_target_from_dict() -> None:
    settings = Settings.from_dict(
        {
            "targets": [
                {
                    "name": "acme-org",
                    "organization": {
                        "source_profile": "base",
                        "role_arn": "arn:aws:iam::123456789012:role/OrgReader",
                        "reader_external_id": "reader-ext",
                        "mfa_serial": "arn:aws:iam::123456789012:mfa/me",
                        "member_role_name": "SecurityAudit-ReadOnly",
                        "external_id": "member-ext",
                        "include_accounts": ["123456789012"],
                        "include_management": False,
                    },
                },
                {"name": "plain", "profile": "p"},
            ]
        }
    )
    org_target, plain = settings.targets
    assert plain.organization is None and plain.reader_target() is plain
    org = org_target.organization
    assert org is not None
    assert org.member_role_name == "SecurityAudit-ReadOnly"
    assert org.include_accounts == ("123456789012",)
    assert org.include_management is False
    assert "member-ext" not in repr(org)
    reader = org_target.reader_target()
    assert reader.organization is None
    assert (reader.source_profile, reader.external_id) == ("base", "reader-ext")
    assert reader.role_arn and reader.mfa_serial


@pytest.mark.parametrize(
    ("data", "match"),
    [
        ({"name": "o", "profile": "p", "organization": {}}, "only 'name' and 'organization'"),
        ({"organization": {"profile": "p", "member_role_name": "R"}}, "needs a 'name'"),
        ({"name": "o", "organization": {"profile": "p"}}, "member_role_name"),
        (
            {"name": "o", "organization": {"profile": "p", "member_role_name": "arn:aws:x"}},
            "member_role_name",
        ),
        ({"name": "o", "organization": {"member_role_name": "R"}}, "org reader"),
        (
            {"name": "o", "organization": {"profile": "p", "member_role_name": "R", "x": 1}},
            "unknown organization keys",
        ),
        (
            {
                "name": "o",
                "organization": {**BASE, "exclude_accounts": ["12"]},
            },
            "12-digit",
        ),
        (
            {
                "name": "o",
                "organization": {**BASE, "include_management": "y"},
            },
            "true or false",
        ),
    ],
)
def test_org_target_rejects_bad_config(data: dict[str, Any], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        Target.from_dict(data)
