"""Agent-facing `ccr` commands print masked data only (D-058)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from awsccr import agentcli, cli, engagement
from awsccr.core.aws_helpers import AccessDenied
from awsccr.privacy.mask import mask_run
from tests.privacy.test_mask import REAL, make_run


@pytest.fixture
def eng(tmp_path: Path) -> engagement.Engagement:
    e = engagement.create(tmp_path / "acme", "Acme Corp")
    run = make_run(e.root)
    summary = json.loads((run / "summary.json").read_text())
    summary["checks"] = [{
        "check_id": "S3-01", "check_title": "S3 Bucket Public Access", "service": "S3",
        "status": "VULNERABLE", "severity": "TBD", "resources_vulnerable": 4,
        "resources_evaluated": 4, "errors": 0, "status_reason": "x",
        "output_path": "s3/s3_bucket_public_access",
    }]  # fmt: skip
    (run / "summary.json").write_text(json.dumps(summary))
    mask_run(run, e.path("masked"), e.path("vault") / "token_map.json")
    return e


def run_ccr(eng: engagement.Engagement, *argv: str) -> int:
    return cli.main(["agent", "--engagement", str(eng.root), *argv])


def test_commands_never_print_real_identifiers(
    eng: engagement.Engagement, capsys: pytest.CaptureFixture[str]
) -> None:
    for argv in (["status"], ["checks"], ["checks", "--service", "s3"], ["show", "S3-01", "--all"]):
        assert run_ccr(eng, *argv) == 0
    out = capsys.readouterr().out
    assert "S3-01" in out and "S3-BUCKET-1" in out
    for real in REAL:
        assert real not in out, real


def test_show_unknown_check_and_no_masked_run(
    eng: engagement.Engagement, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_ccr(eng, "show", "EC2-99") == 2
    empty = engagement.create(tmp_path / "empty", "Empty")
    assert cli.main(["agent", "--engagement", str(empty.root), "status"]) == 2
    assert "no masked run" in capsys.readouterr().err


def test_rerun_refusals(eng: engagement.Engagement, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_ccr(eng, "rerun", "--checks", "IAM-14") == 2  # no confirmed scope
    eng.save_meta(scope={"method": "keys", "account_id": "123456789012"})
    assert run_ccr(eng, "rerun", "--checks", "IAM-14") == 2
    eng.save_meta(scope={"method": "role", "mfa_serial": "arn:mfa", "account_id": "1"})
    assert run_ccr(eng, "rerun", "--checks", "IAM-14") == 2
    eng.save_meta(scope={"method": "organization", "profile": "p", "account_id": "1"})
    assert run_ccr(eng, "rerun", "--checks", "IAM-14") == 2
    err = capsys.readouterr().err
    assert "no confirmed scope" in err and "re-run from the UI" in err
    assert "AWS Organization" in err


def test_rerun_checks_account_and_masks(
    eng: engagement.Engagement, session: object, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    import awsccr.core.session as session_mod

    monkeypatch.setattr(session_mod, "open_session", lambda target, **kw: session)
    eng.save_meta(scope={"method": "profile", "profile": "p", "account_id": "9" * 12,
                         "regions": ["us-east-1"]})  # fmt: skip
    assert run_ccr(eng, "rerun", "--checks", "IAM-14") == 2
    assert "different account" in capsys.readouterr().err
    eng.save_meta(scope={"method": "profile", "profile": "p", "account_id": "123456789012",
                         "regions": ["us-east-1"]})  # fmt: skip
    assert run_ccr(eng, "rerun", "--checks", "IAM-14") == 0
    out = capsys.readouterr().out
    assert "IAM-14" in out and "123456789012" not in out
    assert len(eng.masked_runs()) == 2


def test_aws_errors_are_reported_without_details(
    eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    def boom(args: object) -> int:
        raise AccessDenied(
            "iam",
            "GetUser",
            "AccessDenied",
            "User arn:aws:iam::123456789012:user/alice.smith is not authorized",
        )

    monkeypatch.setattr(agentcli, "cmd_status", boom)
    parser_func = agentcli._wrap(agentcli.cmd_status)
    assert parser_func(object()) == 2  # type: ignore[arg-type]
    err = capsys.readouterr().err
    assert "AccessDenied on GetUser" in err and "alice" not in err and "1234" not in err


def test_checks_marks_muted(eng: engagement.Engagement, capsys: pytest.CaptureFixture[str]) -> None:
    masked = eng.latest_masked()
    assert masked is not None
    path = masked / "summary.json"
    summary = json.loads(path.read_text())
    assert run_ccr(eng, "checks") == 0
    assert "MUTED" not in capsys.readouterr().out
    summary["checks"][0] |= {"resources_muted": 1, "fully_muted": False}
    path.write_text(json.dumps(summary))
    assert run_ccr(eng, "checks") == 0
    assert "[muted 1/4]" in capsys.readouterr().out
    summary["checks"][0] |= {"resources_muted": 4, "fully_muted": True}
    path.write_text(json.dumps(summary))
    assert run_ccr(eng, "checks", "--status", "VULNERABLE") == 0
    assert "[MUTED: accepted risk]" in capsys.readouterr().out
