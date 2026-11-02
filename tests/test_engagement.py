"""Engagement folders, run provenance and in-memory credentials."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from awsccr import cli, engagement
from awsccr.core.config import ChecksConfig, StaticCredentials, Target
from awsccr.core.provenance import COMMIT_ENV, config_sha256, provenance
from awsccr.core.session import AccountSession, open_session


def test_create_layout_and_load(tmp_path: Path) -> None:
    eng = engagement.create(tmp_path / "acme-2026", "Acme Corp", notes="kickoff")
    for name in engagement.SUBDIRS:
        assert eng.path(name).is_dir()
    for name in engagement.PRIVATE_DIRS:
        assert stat.S_IMODE(eng.path(name).stat().st_mode) == 0o700
    assert eng.checks_path.is_file()
    assert eng.checks_config().threshold("admin_ports", None) == [22, 3389]
    loaded = engagement.load(tmp_path / "acme-2026")
    assert loaded.client == "Acme Corp" and loaded.meta["notes"] == "kickoff"
    assert loaded.meta["masking"] is True and loaded.runs() == []


def test_create_refuses_non_empty_folder(tmp_path: Path) -> None:
    (tmp_path / "old").mkdir()
    (tmp_path / "old" / "leftover.json").write_text("{}")
    with pytest.raises(engagement.EngagementError, match="not empty"):
        engagement.create(tmp_path / "old", "Acme")
    with pytest.raises(engagement.EngagementError, match="client"):
        engagement.create(tmp_path / "new", "  ")


def test_load_rejects_non_engagement(tmp_path: Path) -> None:
    with pytest.raises(engagement.EngagementError, match="not an engagement"):
        engagement.load(tmp_path)
    eng = engagement.create(tmp_path / "e", "Acme")
    (eng.root / "vault").rmdir()
    with pytest.raises(engagement.EngagementError, match="vault"):
        engagement.load(eng.root)


def test_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(COMMIT_ENV, "abc123")
    info = provenance(ChecksConfig())
    assert info["git_commit"] == "abc123"
    assert len(info["catalog_sha256"]) == 64 and info["tool_version"]
    a = ChecksConfig(disabled={"EC2-01", "IAM-02"}, thresholds={"x": 1})
    b = ChecksConfig(disabled={"IAM-02", "EC2-01"}, thresholds={"x": 1})
    assert config_sha256(a) == config_sha256(b) != config_sha256(ChecksConfig())


def test_static_credentials_never_printed(aws: None) -> None:
    secret = "wJalrXUtnFEMI-not-real"  # pragma: allowlist secret
    target = Target(
        name="pasted",
        credentials=StaticCredentials("AKIDEXAMPLE", secret, "token-xyz"),
    )
    assert secret not in repr(target) and "token-xyz" not in repr(target)
    session = open_session(target)
    assert session.caller_identity()["Account"] == "123456789012"


def test_settings_file_cannot_carry_credentials() -> None:
    with pytest.raises(ValueError, match="unknown target keys"):
        Target.from_dict({"profile": "p", "credentials": {"access_key_id": "x"}})


def test_cli_engagement_and_run(
    tmp_path: Path,
    session: AccountSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = tmp_path / "acme"
    assert cli.main(["engagement", "new", str(folder), "--client", "Acme"]) == 0
    assert cli.main(["engagement", "new", str(folder), "--client", "Acme"]) == 2
    monkeypatch.setattr(cli, "open_session", lambda target, **kw: session)
    code = cli.main(["run", "--engagement", str(folder), "--profile", "x", "--check", "IAM-14"])
    assert code == 0
    eng = engagement.load(folder)
    [run] = eng.runs()
    assert run.parent.parent == eng.path("runs")
    summary = json.loads((run / "summary.json").read_text())
    assert summary["run"]["client"] == "Acme"
    assert set(summary["run"]["provenance"]) == {
        "tool_version",
        "git_commit",
        "catalog_sha256",
        "checks_config_sha256",
    }
    assert cli.main(["engagement", "show", str(folder)]) == 0
    assert "run: runs/Acme/" in capsys.readouterr().out


def test_runs_ordered_by_timestamp_across_client_folders(tmp_path: Path) -> None:
    """Renaming the client must not make an older run look like the latest."""
    eng = engagement.create(tmp_path / "e", "Acme")
    for client, stamp in (("trial", "20261027T110241Z"), ("Trial-renamed", "20261102T115932Z")):
        run = eng.path("runs") / client / stamp
        run.mkdir(parents=True)
        (run / "summary.json").write_text("{}")
    assert [r.name for r in eng.runs()] == ["20261027T110241Z", "20261102T115932Z"]
    latest = eng.latest_run()
    assert latest is not None and latest.parent.name == "Trial-renamed"
