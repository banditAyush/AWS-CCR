"""Shared pytest configuration.

Every test runs with fake credentials and empty AWS config files so nothing
can reach a real AWS account.
"""

from __future__ import annotations

import functools
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from awsccr.core.aws_helpers import CALL_LOG, RECORDER  # noqa: E402
from awsccr.core.session import AccountSession  # noqa: E402

FAKE_ACCOUNT = "123456789012"


@pytest.fixture(autouse=True)
def _isolated_aws(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    empty = tmp_path_factory.mktemp("awscfg")
    for var in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_ROLE_ARN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(empty / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(empty / "credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    # CLI tests must not append to the repo's output/command_log.jsonl (D-084).
    monkeypatch.setenv("AWSCCR_COMMAND_LOG", str(empty))


@pytest.fixture
def aws() -> Iterator[None]:
    with mock_aws():
        yield


@pytest.fixture
def session(aws: None) -> AccountSession:
    """An AccountSession backed by moto (account 123456789012)."""
    return AccountSession(
        boto3.Session(region_name="us-east-1"), name="test", home_region="us-east-1", max_attempts=2
    )


@pytest.fixture(autouse=True)
def _clear_recorder(request: pytest.FixtureRequest) -> Iterator[None]:
    """Clear the recorder; in service tests, check the policy scan saw every call."""
    RECORDER.clear()
    CALL_LOG.take()
    yield
    if "services" in request.node.path.parts:
        from awsccr.policy.generator import Operation

        scanned = _static_operations()
        missed = {
            f"{op.service}.{op.method}"
            for op in RECORDER.operations()
            if Operation(op.service, op.method) not in scanned
        }
        assert not missed, f"gen-policy static scan misses: {sorted(missed)}"
    RECORDER.clear()


@functools.cache
def _static_operations() -> frozenset[Any]:
    from awsccr.policy.generator import scan_sources

    return frozenset(scan_sources()[0])


@pytest.fixture(autouse=True)
def no_real_claude_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """The AI review page shows the login state: never run the real `claude` for that."""
    import time

    from awsccr.agents import claude_session

    status = {"installed": False, "logged_in": False, "plan": "", "method": ""}
    monkeypatch.setattr(claude_session, "_auth_cache", (time.monotonic(), status))
