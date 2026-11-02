"""Target expansion: plain targets, organization targets, member assume-role (D-078)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from botocore.credentials import RefreshableCredentials

from awsccr import cli
from awsccr.core import aws_helpers, targets
from awsccr.core.aws_helpers import AccessDenied
from awsccr.core.config import OrganizationSource, Target
from awsccr.core.session import AccountSession, assume_from
from awsccr.core.targets import ExpandedTargets, expand_targets
from tests.core.test_org import make_org


def org_target(**kw: Any) -> Target:
    return Target(
        name="acme-org",
        organization=OrganizationSource.from_dict(
            {"profile": "mgmt", "member_role_name": "Audit", "external_id": "ext-1", **kw}
        ),
    )


def opener_for(session: AccountSession, seen: list[Target] | None = None) -> Any:
    def opener(target: Target, **kw: Any) -> AccountSession:
        if seen is not None:
            seen.append(target)
        return session

    return opener


def test_plain_targets_unchanged(session: AccountSession) -> None:
    seen: list[Target] = []
    out = expand_targets(
        [Target(name="p", profile="p")],
        region_request=["us-east-1", "xx-fake-1"],
        opener=opener_for(session, seen),
    )
    [t] = out.account_targets
    assert t.session is session and t.organization is None
    assert (t.regions, t.skipped_regions) == (["us-east-1"], ["xx-fake-1"])
    assert out.notes == ["note: p: regions not enabled, skipped: xx-fake-1"]
    assert out.failures == [] and out.skipped == [] and out.organizations == {}
    assert seen[0].name == "p"


def test_org_expansion_assumes_member_roles(session: AccountSession) -> None:
    ids = make_org()
    seen: list[Target] = []
    out = expand_targets(
        [org_target()], region_request=["us-east-1"], opener=opener_for(session, seen)
    )
    assert seen[0].organization is None and seen[0].profile == "mgmt"  # reader hop
    assert out.failures == []
    by_id = {t.session.account_id: t for t in out.account_targets}
    assert set(by_id) == set(ids.values())
    assert all(t.organization == "acme-org" and t.regions == ["us-east-1"] for t in by_id.values())
    assert by_id[ids["dev"]].session.name == "dev"
    # The reader's own account reuses the reader credentials (no assume-role).
    assert by_id[session.account_id].session.boto_session is session.boto_session
    assert by_id[ids["dev"]].session.boto_session is not session.boto_session
    assert "acme-org" in out.organizations
    assert any("3 account(s) to scan, 0 failed" in n for n in out.notes)


def test_assume_failure_recorded_and_run_continues(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = make_org()
    real = targets.assume_from
    arns: list[str] = []

    def flaky(base: AccountSession, role_arn: str, **kw: Any) -> AccountSession:
        arns.append(role_arn)
        if f"::{ids['dev']}:" in role_arn:
            raise AccessDenied(
                "sts", "AssumeRole", "AccessDenied", "not authorized; secret=Abc123SuperSecretValue"
            )
        return real(base, role_arn, **kw)

    monkeypatch.setattr(targets, "assume_from", flaky)
    out = expand_targets([org_target()], opener=opener_for(session))
    assert f"arn:aws:iam::{ids['dev']}:role/Audit" in arns
    [failure] = out.failures
    assert (failure.account_id, failure.name) == (ids["dev"], "dev")
    assert failure.error_type == "AccessDenied"
    assert "Abc123SuperSecretValue" not in failure.message
    assert {t.session.account_id for t in out.account_targets} == {ids["prod"], ids["master"]}
    assert any("not scanned" in n for n in out.notes)
    entry = failure.to_dict()
    assert entry["status"] == "ERROR" and entry["organization"] == "acme-org"


def test_org_error_is_a_failure(session: AccountSession) -> None:
    out = expand_targets([org_target()], opener=opener_for(session))
    assert out.account_targets == []
    [failure] = out.failures
    assert failure.error_type == "NotInOrganization"
    assert failure.account_id == session.account_id


def test_missing_include_and_duplicate_plain(session: AccountSession) -> None:
    ids = make_org()
    unknown = "9" * 12
    out = expand_targets(
        [
            Target(name="plain", profile="p"),
            org_target(include_accounts=[ids["master"], ids["dev"], unknown]),
        ],
        opener=opener_for(session),
    )
    assert [f.account_id for f in out.failures] == [unknown]
    assert out.failures[0].error_type == "NotInOrganization"
    reasons = {s.account_id: s.reason for s in out.skipped}
    assert reasons[ids["master"]] == "already scanned by target test"
    assert reasons[ids["prod"]] == "not in include_accounts"
    assert [t.session.account_id for t in out.account_targets] == [ids["master"], ids["dev"]]


def test_assume_from_refreshes_and_caps_duration(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = make_org()
    calls: list[dict[str, Any]] = []
    real_call = aws_helpers.call

    def spy(client: Any, method: str, **kw: Any) -> dict[str, Any]:
        if method == "assume_role":
            calls.append(kw)
        return real_call(client, method, **kw)

    monkeypatch.setattr(aws_helpers, "call", spy)
    member = assume_from(
        session,
        f"arn:aws:iam::{ids['dev']}:role/Audit",
        name="dev",
        external_id="ext-1",
        session_duration=43200,
    )
    assert len(calls) == 1
    assert calls[0]["DurationSeconds"] == 3600  # chained sessions are capped at 1 hour
    assert calls[0]["ExternalId"] == "ext-1"
    assert "SerialNumber" not in calls[0] and "TokenCode" not in calls[0]
    creds = member.boto_session.get_credentials()
    assert isinstance(creds, RefreshableCredentials)
    assert member.account_id == ids["dev"]
    # Expire the credentials: the next use re-assumes the role.
    creds._expiry_time = datetime.now(UTC) - timedelta(minutes=1)
    creds.get_frozen_credentials()
    assert len(calls) == 2


def test_cli_run_org_end_to_end(
    session: AccountSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ids = make_org()
    creds = tmp_path / "credentials"
    creds.write_text("[mgmt]\naws_access_key_id = testing\naws_secret_access_key = testing\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds))
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "client: Acme\n"
        "targets:\n"
        "  - name: acme-org\n"
        "    organization:\n"
        "      profile: mgmt\n"
        "      member_role_name: Audit\n"
        "      exclude_accounts: ['" + ids["prod"] + "']\n"
    )
    real = targets.assume_from

    def flaky(base: AccountSession, role_arn: str, **kw: Any) -> AccountSession:
        if f"::{ids['dev']}:" in role_arn:
            raise AccessDenied("sts", "AssumeRole", "AccessDenied", "not authorized")
        return real(base, role_arn, **kw)

    monkeypatch.setattr(targets, "assume_from", flaky)
    out_dir = tmp_path / "out"
    code = cli.main(
        ["run", "--config", str(settings), "--output-dir", str(out_dir), "--check", "IAM-14"]
    )
    assert code == 1  # a failed account never reads as a clean run
    assert "could not be scanned" in capsys.readouterr().err
    [summary_path] = out_dir.glob("*/*/summary.json")
    summary = json.loads(summary_path.read_text())
    accounts = {a["account_id"]: a for a in summary["run"]["accounts"]}
    assert accounts[ids["master"]]["organization"] == "acme-org"
    assert accounts[ids["dev"]]["status"] == "ERROR"
    assert accounts[ids["prod"]]["status"] == "SKIPPED"
    status = {a["account_id"]: a for a in summary["accounts_status"]["accounts"]}
    assert status[ids["master"]]["status"] == "SCANNED"
    assert sum(status[ids["master"]]["status_counts"].values()) == 1
    assert status[ids["dev"]]["error_type"] == "AccessDenied"
    assert summary["accounts_status"]["totals"] == {"ERROR": 1, "SCANNED": 1, "SKIPPED": 1}
    assert "example.com" not in summary_path.read_text()


def test_cli_run_org_unreadable_is_usage_error(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "client: Acme\ntargets:\n  - name: o\n    organization:\n"
        "      profile: mgmt\n      member_role_name: Audit\n"
    )
    monkeypatch.setattr(cli, "open_session", lambda target, **kw: session)
    code = cli.main(
        ["run", "--config", str(settings), "--output-dir", str(tmp_path), "--check", "IAM-14"]
    )
    assert code == 2
    assert not list(tmp_path.glob("*/*/summary.json"))


def test_expanded_targets_defaults() -> None:
    out = ExpandedTargets()
    assert out.account_targets == [] and out.failures == [] and out.notes == []
