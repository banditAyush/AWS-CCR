"""Post-process seams (D-074): steps, artifacts, extras, per-resource severity, run read-back."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from awsccr.core import postprocess
from awsccr.core.collector import Collector, CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.postprocess import PostContext, PostOptions
from awsccr.core.runner import AccountTarget, RunResult, execute
from awsccr.core.session import AccountSession
from awsccr.reporting.output import write_run
from awsccr.reporting.runio import load_run
from tests.core.test_runner_e2e import checks


def annotate(run: RunResult, ctx: PostContext) -> None:
    for outcome in run.outcomes:
        for r in outcome.vulnerable_resources:
            r.severity = "High"
            r.severity_source = "context"
            r.mute = {"reason": "accepted", "expires": "2099-01-01"}
    run.artifacts["inventory"] = {
        "resources": [
            {"resource_type": "eip", "resource_id": "1.2.3.4", "ports": [22], "auth": "=x"}
        ],
        "not_collected": ["cloudfront"],
    }
    run.summary_extras["inventory_count"] = 1
    run.check_extras["EC2-04"] = {"resources_muted": 1}


def broken(run: RunResult, ctx: PostContext) -> None:
    raise RuntimeError("step failed")


def test_steps_annotate_and_write(
    session: AccountSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(postprocess, "load_steps", lambda: [annotate, broken])
    target = AccountTarget(session, ["us-east-1"])
    run = execute(checks(), [target], client="Acme", config=ChecksConfig(), post=PostOptions())
    assert run.summary_extras["postprocess_errors"] == [
        {"step": "broken", "error": "RuntimeError: step failed"}
    ]
    run_dir = write_run(run, tmp_path, timestamp="20260101T000000Z")

    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["inventory_count"] == 1
    row = next(c for c in summary["checks"] if c["check_id"] == "EC2-04")
    assert row["resources_muted"] == 1

    doc = json.loads((run_dir / "ec2/imdsv2_not_enabled/all_resources.json").read_text())
    vuln = next(r for r in doc["resources"] if not r["compliant"])
    ok = next(r for r in doc["resources"] if r["compliant"])
    assert vuln["severity"] == "High" and vuln["mute"]["reason"] == "accepted"
    assert "severity" not in ok and "mute" not in ok

    with (run_dir / "ec2/imdsv2_not_enabled/vulnerable_resources.csv").open() as f:
        assert next(csv.DictReader(f))["severity"] == "High"

    inv = json.loads((run_dir / "inventory.json").read_text())
    assert inv["not_collected"] == ["cloudfront"]
    with (run_dir / "inventory.csv").open() as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == ["resource_type", "resource_id", "auth"]
        assert next(reader)["auth"] == "'=x"

    loaded = load_run(run_dir)
    assert loaded.checks["EC2-04"].status == "VULNERABLE"
    assert len(loaded.checks["EC2-04"].vulnerable()) == 1
    assert loaded.artifact("inventory") == inv
    assert loaded.artifact("missing") is None


def test_default_steps_leave_run_unchanged(session: AccountSession) -> None:
    target = AccountTarget(session, ["us-east-1"])
    run = execute(checks(), [target], client="Acme", config=ChecksConfig())
    assert set(run.artifacts) <= {
        "exposure",
        "iam_analysis",
        "attack_paths",
        "attack_signals",
    }  # D-079..D-090
    assert run.check_extras == {}
    assert "postprocess_errors" not in run.summary_extras


def test_invalid_artifact_name(session: AccountSession, tmp_path: Path) -> None:
    run = execute(checks()[:1], [AccountTarget(session, ["us-east-1"])], client="Acme")
    run.artifacts["summary"] = {}
    with pytest.raises(ValueError):
        write_run(run, tmp_path)


def test_load_run_requires_summary(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_run(tmp_path)


class Dummy(Collector):
    service = "ec2"

    def thing(self) -> int:
        return self.memo("thing", lambda: 42)


def test_peek_and_cached_never_create(session: AccountSession) -> None:
    cache = CollectorCache()
    assert cache.cached(Dummy) == []
    col = cache.get(Dummy, session, "us-east-1")
    assert col.peek("thing") is None
    assert col.thing() == 42
    assert col.peek("thing") == (True, 42)
    assert cache.cached(Dummy) == [col]
