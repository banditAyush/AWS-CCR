"""LAMBDA-01..LAMBDA-08. moto lacks ListFunctionUrlConfigs; it is stubbed per test."""

from __future__ import annotations

import base64
import io
import json
import zipfile
from datetime import UTC, datetime
from typing import Any

import boto3
import pytest

from awsccr.core import clock
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.iam.collector import IamCollector
from awsccr.services.lambda_.checks.code_signing_not_enabled import CodeSigningNotEnabled
from awsccr.services.lambda_.checks.environment_variable_encryption_at_rest import (
    EnvironmentVariableEncryptionAtRest as AtRest,
)
from awsccr.services.lambda_.checks.environment_variable_encryption_in_transit_disabled import (
    EnvironmentVariableEncryptionInTransitDisabled as InTransit,
)
from awsccr.services.lambda_.checks.function_url_in_use import FunctionUrlInUse
from awsccr.services.lambda_.checks.function_with_admin_privileges import (
    FunctionWithAdminPrivileges as AdminRole,
)
from awsccr.services.lambda_.checks.lambda_cross_account_access import (
    LambdaCrossAccountAccess as CrossAccount,
)
from awsccr.services.lambda_.checks.lambda_function_unrestricted_access_exposed import (
    LambdaFunctionUnrestrictedAccessExposed as Exposed,
)
from awsccr.services.lambda_.checks.lambda_function_using_outdated_runtime import (
    LambdaFunctionUsingOutdatedRuntime as Runtime,
)
from awsccr.services.lambda_.collector import LambdaCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
FOREIGN = "4444" + "5555" + "6666"
ALL_CHECKS = [
    FunctionUrlInUse,
    AdminRole,
    CodeSigningNotEnabled,
    InTransit,
    AtRest,
    Exposed,
    CrossAccount,
    Runtime,
]
PARTIAL = (AdminRole, Exposed, CrossAccount)
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


@pytest.fixture
def lam(aws: None) -> Any:
    return boto3.client("lambda", region_name=REGION)


@pytest.fixture
def iam(aws: None) -> Any:
    return boto3.client("iam", region_name=REGION)


@pytest.fixture(autouse=True)
def _no_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(LambdaCollector, "url_configs", lambda self, name: [])


def role(iam: Any, name: str = "fn-role", policy: dict[str, Any] | None = None) -> str:
    arn: str = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(TRUST))["Role"][
        "Arn"
    ]
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="p", PolicyDocument=json.dumps(policy))
    return arn


def function(lam: Any, role_arn: str, name: str, runtime: str = "python3.12", **kw: Any) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("f.py", "def h(e, c):\n    return 1\n")
    lam.create_function(
        FunctionName=name,
        Runtime=runtime,
        Role=role_arn,
        Handler="f.h",
        Code={"ZipFile": buf.getvalue()},
        **kw,
    )


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_function_url(
    session: AccountSession, lam: Any, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = role(iam)
    for n in ("public-url", "iam-url", "no-url"):
        function(lam, r, n)
    urls = {
        "public-url": [{"FunctionUrl": "https://x", "AuthType": "NONE"}],
        "iam-url": [{"FunctionUrl": "https://y", "AuthType": "AWS_IAM"}],
        "no-url": [],
    }
    monkeypatch.setattr(LambdaCollector, "url_configs", lambda self, name: urls[name])
    result, status = run_check(FunctionUrlInUse(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["public-url"].details["rating_condition"] == "Auth type is set to 'none'"
    assert not res["iam-url"].compliant and "IAM" in res["iam-url"].details["rating_condition"]
    assert res["no-url"].compliant


def test_function_url_clean(session: AccountSession, lam: Any, iam: Any) -> None:
    function(lam, role(iam), "no-url")
    _, status = run_check(FunctionUrlInUse(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_admin_role(session: AccountSession, lam: Any, iam: Any) -> None:
    admin = role(
        iam,
        "admin-role",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        },
    )
    narrow = role(
        iam,
        "narrow-role",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"}],
        },
    )
    wild = role(
        iam,
        "wild-role",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"}],
        },
    )
    function(lam, admin, "admin-fn")
    function(lam, narrow, "narrow-fn")
    function(lam, wild, "wild-fn")
    result, status = run_check(AdminRole(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["admin-fn"].compliant and "administrator" in res["admin-fn"].reason
    assert not res["wild-fn"].compliant and "permissive" in res["wild-fn"].reason
    assert res["narrow-fn"].compliant


def test_admin_role_clean_is_manual_review(session: AccountSession, lam: Any, iam: Any) -> None:
    function(lam, role(iam), "fn")
    _, status = run_check(AdminRole(), session, REGION)
    assert status is Status.MANUAL_REVIEW


def test_admin_role_iam_denied(
    session: AccountSession, lam: Any, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    function(lam, role(iam), "fn")
    deny(monkeypatch, IamCollector, "authorization_details", "iam")
    result, status = run_check(AdminRole(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_code_signing(
    session: AccountSession, lam: Any, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = role(iam)
    function(lam, r, "signed")
    function(lam, r, "unsigned")
    monkeypatch.setattr(
        LambdaCollector,
        "code_signing_config",
        lambda self, n: "arn:aws:lambda:csc" if n == "signed" else None,
    )
    result, status = run_check(CodeSigningNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["signed"].compliant and not res["unsigned"].compliant


def test_code_signing_clean(
    session: AccountSession, lam: Any, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    function(lam, role(iam), "signed")
    monkeypatch.setattr(LambdaCollector, "code_signing_config", lambda self, n: "arn:csc")
    _, status = run_check(CodeSigningNotEnabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def kms_blob() -> str:
    return base64.b64encode(b"\x01\x02\x02\x00" + b"x" * 60).decode()


def test_env_in_transit_never_outputs_values(session: AccountSession, lam: Any, iam: Any) -> None:
    r = role(iam)
    secret = "hunter2-not-a-real-secret"  # pragma: allowlist secret
    function(lam, r, "plain", Environment={"Variables": {"DB_PASSWORD": secret}})
    function(lam, r, "helpers", Environment={"Variables": {"DB_PASSWORD": kms_blob()}})
    function(lam, r, "none")
    result, status = run_check(InTransit(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["plain"].compliant
    assert res["plain"].details["plaintext_variable_names"] == ["DB_PASSWORD"]
    assert res["helpers"].compliant and res["none"].compliant
    assert secret not in json.dumps([r.as_dict() for r in result.resources], default=str)


def test_env_in_transit_clean(session: AccountSession, lam: Any, iam: Any) -> None:
    function(lam, role(iam), "helpers", Environment={"Variables": {"A": kms_blob()}})
    _, status = run_check(InTransit(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_env_at_rest(session: AccountSession, lam: Any, iam: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    r = role(iam)
    function(lam, r, "default-key", Environment={"Variables": {"A": "b"}})
    function(lam, r, "cmk", Environment={"Variables": {"A": "b"}}, KMSKeyArn=key)
    function(lam, r, "no-vars")
    result, status = run_check(AtRest(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["default-key"].details["rating_condition"] == "Encryption present, not using CMK"
    assert res["cmk"].compliant and res["no-vars"].compliant


def test_env_at_rest_clean(session: AccountSession, lam: Any, iam: Any) -> None:
    function(lam, role(iam), "no-vars")
    _, status = run_check(AtRest(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def permission(lam: Any, fn: str, sid: str, principal: str, **kw: Any) -> None:
    lam.add_permission(
        FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction", Principal=principal, **kw
    )


def test_exposed_and_cross_account(session: AccountSession, lam: Any, iam: Any) -> None:
    r = role(iam)
    for n in ("open", "scoped", "foreign", "private"):
        function(lam, r, n)
    permission(lam, "open", "anyone", "*")
    permission(lam, "scoped", "s3", "s3.amazonaws.com", SourceAccount="123456789012")
    permission(lam, "foreign", "other", FOREIGN)
    exposed, e_status = run_check(Exposed(), session, REGION)
    cross, c_status = run_check(CrossAccount(), session, REGION)
    assert e_status is Status.VULNERABLE and c_status is Status.VULNERABLE
    e, c = by_name(exposed), by_name(cross)
    assert not e["open"].compliant and e["scoped"].compliant and e["private"].compliant
    assert not c["foreign"].compliant and c["foreign"].details["foreign_accounts"] == [FOREIGN]
    assert c["scoped"].compliant


def test_exposed_clean_is_manual_review(session: AccountSession, lam: Any, iam: Any) -> None:
    function(lam, role(iam), "private")
    _, status = run_check(Exposed(), session, REGION)
    assert status is Status.MANUAL_REVIEW


def test_outdated_runtime(
    session: AccountSession, lam: Any, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(clock, "now", lambda: datetime(2026, 10, 1, tzinfo=UTC))
    r = role(iam)
    function(lam, r, "old", runtime="python3.8")
    function(lam, r, "soon", runtime="dotnet8")
    function(lam, r, "current", runtime="python3.12")
    result, status = run_check(Runtime(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["old"].compliant and "was deprecated" in res["old"].reason
    assert not res["soon"].compliant and "(40 days)" in res["soon"].reason
    assert res["current"].compliant


def test_outdated_runtime_clean(session: AccountSession, lam: Any, iam: Any) -> None:
    function(lam, role(iam), "current", runtime="python3.12")
    _, status = run_check(Runtime(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_functions(session: AccountSession, check: type) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is (Status.MANUAL_REVIEW if check in PARTIAL else Status.NOT_APPLICABLE)


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, LambdaCollector, "functions", "lambda")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
