"""IAM test fixtures."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import pytest

from awsccr.core import clock
from awsccr.services.iam.collector import IamCollector

HEADER = [
    "user",
    "arn",
    "user_creation_time",
    "password_enabled",
    "password_last_used",
    "password_last_changed",
    "password_next_rotation",
    "mfa_active",
    "access_key_1_active",
    "access_key_1_last_rotated",
    "access_key_1_last_used_date",
    "access_key_1_last_used_region",
    "access_key_1_last_used_service",
    "access_key_2_active",
    "access_key_2_last_rotated",
    "access_key_2_last_used_date",
    "access_key_2_last_used_region",
    "access_key_2_last_used_service",
    "cert_1_active",
    "cert_1_last_rotated",
    "cert_2_active",
    "cert_2_last_rotated",
]

ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
S3_ALL_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
}
READ_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}],
}


def iso(days_ago: float | None) -> str:
    if days_ago is None:
        return "N/A"
    return (datetime.now(UTC) - timedelta(days=days_ago)).isoformat()


def row(user: str, console: bool = False, **fields: Any) -> dict[str, str]:
    """A credential report row; ``console`` sets the password_enabled column."""
    base = {h: "N/A" for h in HEADER}
    base.update(
        user=user,
        arn=f"arn:aws:iam::123456789012:{'root' if user == '<root_account>' else 'user/' + user}",
        mfa_active="false",
        access_key_1_active="false",
        access_key_2_active="false",
    )
    base[HEADER[3]] = "true" if console else "false"  # HEADER[3] is password_enabled
    base.update({k: str(v) for k, v in fields.items()})
    return base


@pytest.fixture
def report(monkeypatch: pytest.MonkeyPatch) -> Callable[[list[dict[str, str]]], None]:
    """Install a fixed credential report."""

    def install(rows: list[dict[str, str]]) -> None:
        monkeypatch.setattr(IamCollector, "credential_report", lambda self: rows)

    return install


@pytest.fixture
def iam(aws: None) -> Any:
    return boto3.client("iam", region_name="us-east-1")


@pytest.fixture
def advance(monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
    """Move the clock forward by N days."""

    def go(days: float) -> None:
        later = datetime.now(UTC) + timedelta(days=days)
        monkeypatch.setattr(clock, "now", lambda: later)

    return go


def local_policy(iam: Any, name: str, doc: dict[str, Any]) -> str:
    arn: str = iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(doc))["Policy"]["Arn"]
    return arn
