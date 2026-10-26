from __future__ import annotations

import base64
import gzip
import json
from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.sensitive_data_in_instance_user_data import (
    SensitiveDataInInstanceUserData,
)
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.user_data_secrets import scan_user_data
from tests.helpers import by_id, deny, run_check
from tests.services.ec2.conftest import launch

PASSWORD = "Pr0dDbPassw0rd!"  # pragma: allowlist secret
SECRET_SCRIPT = f"#!/bin/bash\nexport DB_PASSWORD={PASSWORD}\nyum -y install httpd\n"


def test_vulnerable_and_never_stores_secret(session: AccountSession, ec2: Any, ami: str) -> None:
    bad = launch(ec2, ami, UserData=SECRET_SCRIPT)
    clean = launch(ec2, ami, UserData="#!/bin/bash\nyum -y install httpd\n")
    result, status = run_check(SensitiveDataInInstanceUserData(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[bad].compliant
    assert res[bad].details["findings"][0]["location"] == "userData line 2"
    assert res[clean].compliant and "verify manually" in res[clean].reason
    dumped = json.dumps([r.as_dict() for r in result.resources], default=str)
    assert PASSWORD not in dumped


def test_clean_is_manual_review(session: AccountSession, ec2: Any, ami: str) -> None:
    launch(ec2, ami, UserData="#!/bin/bash\necho hi\n")
    launch(ec2, ami)
    _, status = run_check(SensitiveDataInInstanceUserData(), session)
    assert status is Status.MANUAL_REVIEW  # partial check


def test_no_resources_is_manual_review(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(SensitiveDataInInstanceUserData(), session)
    assert status is Status.MANUAL_REVIEW


def test_access_denied(
    session: AccountSession, ec2: Any, ami: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    launch(ec2, ami)
    deny(monkeypatch, Ec2Collector, "instance_attribute")
    result, status = run_check(SensitiveDataInInstanceUserData(), session)
    assert status is Status.ERROR and result.resources == []


def test_gzip_and_mime_user_data() -> None:
    gz = base64.b64encode(gzip.compress(SECRET_SCRIPT.encode())).decode()
    scan = scan_user_data(gz)
    assert scan.findings and scan.decode_note == "gzip-compressed"
    mime = (
        'Content-Type: multipart/mixed; boundary="B"\nMIME-Version: 1.0\n\n--B\n'
        'Content-Type: text/x-shellscript; charset="us-ascii"\n\n'
        f"{SECRET_SCRIPT}\n--B--\n"
    )
    scan = scan_user_data(base64.b64encode(mime.encode()).decode())
    assert scan.findings and "text/x-shellscript" in scan.findings[0].location
    assert all(PASSWORD not in f.preview for f in scan.findings)
    assert scan_user_data(None).present is False
