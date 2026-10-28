"""PoC evidence capture: safe commands, isolated credentials, redacted output (D-065)."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import zipfile
from typing import Any

import pytest

from awsccr import engagement, evidence
from awsccr.agents.repro import fill, load
from awsccr.agents.validate import validate_work
from awsccr.privacy.tokens import TokenMap
from awsccr.web import ai
from tests.agents.test_runner import eng as eng  # fixture re-export
from tests.agents.test_validate import finding, triage

ACCOUNT = "123456789012"
REAL_BUCKET = "acme-prod-logs"
FAKE_SECRET = "wJalrXUtnFEMI-evidence-test-not-real"  # pragma: allowlist secret
FAKE_KEY_ID = "AK" + "IA" + "TESTONLY" * 2  # built at runtime: never a literal key ID
LOGGING = "aws s3api get-bucket-logging --bucket S3-BUCKET-1 --region eu-west-1 --profile {profile}"
STEPS = [
    {"description": "Read the logging configuration of the bucket.", "command": LOGGING},
    {"description": "Find the metric filter first.",
     "command": "aws cloudwatch describe-alarms-for-metric --metric-name {metric_name} "
                "--namespace {namespace} --region eu-west-1 --profile {profile}"},
    {"description": "Look at the console for context.", "command": None},
]  # fmt: skip


class FakeCli:
    """Stands in for subprocess.run; records argv and env per call."""

    def __init__(self, replies: list[tuple[int, str, str]]) -> None:
        self.replies = replies
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def __call__(self, argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        self.calls.append((argv, env))
        code, out, err = self.replies.pop(0)
        return subprocess.CompletedProcess(argv, code, out, err)


@pytest.fixture
def ready(eng: engagement.Engagement) -> engagement.Engagement:
    tokens = TokenMap()
    tokens.token(REAL_BUCKET, "s3-bucket")
    tokens.save(eng.path("vault") / "token_map.json")
    eng.save_meta(scope={"profile": "client-audit", "account_id": ACCOUNT})
    (eng.path("work") / "triage").mkdir(exist_ok=True)
    (eng.path("work") / "triage" / "S3-03.json").write_text(json.dumps(triage()))
    (eng.path("work") / "approvals.json").write_text(json.dumps(
        {"S3-03": {"status": "approved", "rating_condition": "Bucket is public"}}))  # fmt: skip
    (eng.path("report") / "findings").mkdir(exist_ok=True)
    (eng.path("report") / "findings" / "S3-03.json").write_text(
        json.dumps(finding(steps_to_reproduce=STEPS))
    )
    return eng


def env() -> dict[str, str]:
    return evidence.cli_env(FAKE_KEY_ID, FAKE_SECRET, None, "us-east-1")


def test_prepare_unmasks_and_refuses_unsafe_commands() -> None:
    tokens = TokenMap()
    tokens.token(REAL_BUCKET, "s3-bucket")
    argv, real, why = evidence.prepare(LOGGING, tokens)
    assert (
        why == ""
        and real == f"aws s3api get-bucket-logging --bucket {REAL_BUCKET} --region eu-west-1"
    )
    assert argv is not None and argv[:2] == ["aws", "s3api"] and "--profile" not in argv
    assert argv[-3:] == ["--output", "json", "--no-cli-pager"]
    for command, reason in [
        ("aws iam list-mfa-devices --user-name {user_name}", "manual"),
        ("aws secretsmanager get-secret-value --secret-id x", "refused"),
        ("aws ssm get-parameter --name x --with-decryption", "refused"),
        ("aws s3api get-object --bucket b --key k out.txt", "refused"),
        ("aws lambda get-function --function-name f", "refused"),
        ("aws ec2 terminate-instances --instance-ids i-1", "refused"),
        ("aws s3 ls; rm -rf ~", "refused"),
    ]:
        argv, _, why = evidence.prepare(command, tokens)
        assert argv is None and why.startswith(reason), (command, why)
    assert evidence.prepare("aws lambda get-function-configuration --function-name f", tokens)[0]


def test_cli_env_uses_only_given_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_PROFILE", "someone-else")
    e = env()
    assert e["AWS_CONFIG_FILE"] == os.devnull and e["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull
    assert "AWS_PROFILE" not in e and "AWS_SESSION_TOKEN" not in e
    with pytest.raises(evidence.EvidenceError):
        evidence.cli_env(None, None, None, "us-east-1")


def test_output_is_redacted_and_readable() -> None:
    lam = {"Environment": {"Variables": {"DB_PASSWORD": FAKE_SECRET, "STAGE": "prod"}},
           "FunctionName": "f", "ClientSecret": FAKE_SECRET,
           "PasswordLastUsed": "2026-09-15", "MinimumPasswordLength": 8,
           "Note": f"password={FAKE_SECRET}"}  # fmt: skip
    text = evidence.render_output(json.dumps(lam), "")
    assert FAKE_SECRET not in text and "prod" not in text  # every Lambda env value is masked
    assert '"FunctionName": "f"' in text and "2026-09-15" in text and '": 8' in text
    report = base64.b64encode(b"user,mfa_active\nalice,false\n").decode()
    out = evidence.render_output(json.dumps({"Content": report, "ReportFormat": "text/csv"}), "")
    assert out == "user,mfa_active\nalice,false"
    err = "An error occurred (NoSuchEntity) when calling GetAccountPasswordPolicy"
    assert evidence.render_output("", err) == err
    long = "\n".join(str(i) for i in range(100))
    assert evidence.trim(long).endswith("60 more lines (full output in evidence file)")


def test_capture_runs_safe_steps_and_stores_privately(ready: engagement.Engagement) -> None:
    cli = FakeCli([(0, json.dumps({"LoggingEnabled": None}), "")])
    result = evidence.capture(ready, env(), ACCOUNT, runner=cli)
    assert [s.status for s in result.steps] == ["ok", "manual"]  # the null command is skipped
    argv, call_env = cli.calls[0]
    assert REAL_BUCKET in argv and call_env["AWS_ACCESS_KEY_ID"] == FAKE_KEY_ID
    assert result.folder.parent == ready.path("runs") / "evidence"
    assert oct(result.folder.stat().st_mode & 0o777) == "0o700"
    full = result.folder / "S3-03-1.txt"
    assert oct(full.stat().st_mode & 0o777) == "0o600"
    assert full.read_text().startswith(f"$ aws s3api get-bucket-logging --bucket {REAL_BUCKET}")
    _, steps = evidence.latest(ready)
    assert steps[("S3-03", 1)].exit_code == 0 and steps[("S3-03", 2)].status == "manual"
    assert ready.runs() == []  # the evidence folder is not mistaken for a scan run


def test_capture_refuses_other_account(ready: engagement.Engagement) -> None:
    with pytest.raises(evidence.EvidenceError, match="different account"):
        evidence.capture(ready, env(), "9" * 12, runner=FakeCli([]))


def test_evidence_only_in_real_view_and_export(ready: engagement.Engagement) -> None:
    evidence.capture(ready, env(), ACCOUNT, runner=FakeCli([(254, "", "NoSuchBucketPolicy")]))
    masked = ai.finding_rows(ready)
    assert "NoSuchBucketPolicy" not in masked[0].text and masked[0].evidence == {
        "error": 1,
        "manual": 1,
    }
    real = ai.finding_rows(ready, real=True)[0].text
    assert "NoSuchBucketPolicy" in real and "exit code 254" in real and REAL_BUCKET in real
    md = ai.export_report(ready).read_text()
    assert "```" in md and "NoSuchBucketPolicy" in md and "manual: needs a value" in md
    assert "NoSuchBucketPolicy" not in (ready.path("report") / "findings.md").read_text()
    zips = list(ready.path("exports").glob("*.zip"))
    with zipfile.ZipFile(zips[0]) as zf:
        assert "evidence/S3-03-1.txt" in zf.namelist()
    assert validate_work(ready) == []  # no real values leaked into work/ or report/


def test_repro_commands_name_the_resource() -> None:
    user: dict[str, Any] = {"resource_type": "iam-user", "resource_name": "IAM-USER-1",
                            "resource_arn": "arn:aws:iam::ACCOUNT-1:user/IAM-USER-1"}  # fmt: skip
    group: dict[str, Any] = {"resource_type": "security-group", "resource_id": "SG-1"}
    mfa = next(c for c in load()["IAM-04"] if "list-mfa-devices" in c)
    assert mfa == "aws iam list-mfa-devices --user-name {user_name?} --profile {profile}"
    assert (
        fill(mfa, user, None)
        == "aws iam list-mfa-devices --user-name IAM-USER-1 --profile {profile}"
    )
    assert fill(mfa, group, None) == "aws iam list-mfa-devices --profile {profile}"
    assert fill(mfa, None, None) == "aws iam list-mfa-devices --profile {profile}"
