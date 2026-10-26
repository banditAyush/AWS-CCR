from __future__ import annotations

from pathlib import Path

import boto3
import pytest

from awsccr.core.config import Target
from awsccr.core.session import AccountSession, open_session


def test_account_id_and_client_cache(session: AccountSession) -> None:
    assert session.account_id == "123456789012"
    assert session.client("ec2", "eu-west-1") is session.client("ec2", "eu-west-1")
    assert session.client("ec2").meta.region_name == "us-east-1"  # home region


def test_retry_config_adaptive(session: AccountSession) -> None:
    cfg = session.client("ec2").meta.config
    assert cfg.retries["mode"] == "adaptive"


def test_resolve_regions(session: AccountSession) -> None:
    enabled = session.enabled_regions()
    assert "us-east-1" in enabled
    assert session.resolve_regions(None) == ([], [])
    regions, skipped = session.resolve_regions(["eu-west-1", "us-east-1", "xx-fake-1"])
    assert regions == ["eu-west-1", "us-east-1"]
    assert skipped == ["xx-fake-1"]
    all_regions, _ = session.resolve_regions("all")
    assert all_regions == enabled


def test_resolve_regions_excludes_not_opted_in(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from awsccr.core import aws_helpers

    def fake_call(client: object, method: str, **kw: object) -> dict[str, object]:
        return {
            "Regions": [
                {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
                {"RegionName": "af-south-1", "OptInStatus": "not-opted-in"},
                {"RegionName": "me-south-1", "OptInStatus": "opted-in"},
            ]
        }

    monkeypatch.setattr(aws_helpers, "call", fake_call)
    assert session.enabled_regions() == ["me-south-1", "us-east-1"]


def test_named_profile(aws: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    creds = tmp_path / "credentials"
    creds.write_text("[audit]\naws_access_key_id = testing\naws_secret_access_key = testing\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds))
    s = open_session(Target(name="t", profile="audit"))
    assert s.boto_session.profile_name == "audit"
    assert s.account_id == "123456789012"


def test_assume_role_with_external_id_and_mfa(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="Audit", AssumeRolePolicyDocument="{}")
    prompted: list[str] = []
    captured: dict[str, object] = {}

    from awsccr.core import aws_helpers

    real_call = aws_helpers.call

    def spy(client: object, method: str, **kw: object) -> dict[str, object]:
        if method == "assume_role":
            captured.update(kw)
        return real_call(client, method, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(aws_helpers, "call", spy)
    target = Target(
        name="t",
        role_arn="arn:aws:iam::123456789012:role/Audit",
        external_id="ext-123",
        mfa_serial="arn:aws:iam::123456789012:mfa/me",
    )
    s = open_session(target, token_prompt=lambda serial: prompted.append(serial) or "123456")
    assert prompted == ["arn:aws:iam::123456789012:mfa/me"]
    assert captured["ExternalId"] == "ext-123"
    assert captured["TokenCode"] == "123456"
    assert captured["SerialNumber"] == "arn:aws:iam::123456789012:mfa/me"
    assert s.account_id == "123456789012"
    assert s.boto_session.get_credentials().access_key != "testing"


def test_target_requires_profile_or_role() -> None:
    with pytest.raises(ValueError):
        Target.from_dict({"name": "x"})
    with pytest.raises(ValueError):
        Target.from_dict({"profile": "p", "bogus": 1})
