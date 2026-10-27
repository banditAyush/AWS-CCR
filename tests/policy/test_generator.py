"""IAM audit policy generator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from awsccr.cli import main
from awsccr.policy.generator import (
    OVERRIDES_PATH,
    POLICY_PATH,
    Operation,
    Overrides,
    build_policy,
    generate,
    is_read_only_action,
    load_overrides,
    render,
    scan_sources,
)


def test_committed_policy_is_current() -> None:
    """Regenerate with `awsccr gen-policy` whenever a collector changes."""
    assert POLICY_PATH.read_text(encoding="utf-8") == render(generate())


def test_scan_resolves_every_call_site() -> None:
    ops, unresolved = scan_sources()
    assert unresolved == []
    assert Operation("iam", "get_account_authorization_details") in ops
    # Calls through CloudTrail's home-region wrapper and STS in the session are found.
    assert Operation("cloudtrail", "get_trail_status") in ops
    assert Operation("sts", "assume_role") in ops


def test_policy_is_read_only_and_excludes_assume_role() -> None:
    build = generate()
    overrides = load_overrides()
    assert build.violations == [] and build.warnings == []
    assert all(is_read_only_action(a, overrides) for a in build.actions)
    assert "sts:AssumeRole" not in build.actions
    assert "sts:AssumeRole" in build.excluded
    assert "access-analyzer:ListAnalyzers" in build.actions  # signing name, not boto3 name
    doc = build.document()
    assert doc["Statement"][0]["Resource"] == "*"


def test_mutating_action_is_a_violation() -> None:
    ops = {Operation("ec2", "terminate_instances"): ["x.py:1"]}
    build = build_policy(ops, Overrides())
    assert build.violations == ["ec2:TerminateInstances"]


def test_data_access_action_is_a_violation() -> None:
    ops = {Operation("secretsmanager", "get_secret_value"): ["x.py:1"]}
    assert build_policy(ops, Overrides()).violations == ["secretsmanager:GetSecretValue"]


def test_overrides_map_prefix_and_action() -> None:
    overrides = Overrides(
        service_prefixes={"monitoring": "cloudwatch"},
        actions={"s3:ListBuckets": ["s3:ListAllMyBuckets"]},
    )
    ops = {
        Operation("s3", "list_buckets"): ["a"],
        Operation("cloudwatch", "describe_alarms"): ["b"],
    }
    build = build_policy(ops, overrides)
    assert build.actions == ["cloudwatch:DescribeAlarms", "s3:ListAllMyBuckets"]
    assert build.sources["s3:ListAllMyBuckets"] == ["s3:ListBuckets"]


def test_unknown_operation_and_stale_override_warn() -> None:
    overrides = Overrides(actions={"s3:GetBucketAcl": ["s3:GetBucketAcl"]})
    build = build_policy({Operation("ec2", "describe_nothing"): ["x.py:3"]}, overrides)
    assert any("describe_nothing" in w for w in build.warnings)
    assert any("s3:GetBucketAcl" in w for w in build.warnings)


def test_recorded_operations_merged(tmp_path: Path) -> None:
    run = tmp_path / "run"
    run.mkdir()
    (run / "operations.json").write_text(
        json.dumps({"operations": [{"service": "kms", "method": "list_aliases"}]})
    )
    build = generate([run])
    assert "kms:ListAliases" in build.actions
    assert any("kms.list_aliases" in w for w in build.warnings)


def test_cli_check_and_write(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "policy.json"
    assert main(["gen-policy", "--out", str(out), "--check"]) == 1
    assert main(["gen-policy", "--out", str(out)]) == 0
    assert main(["gen-policy", "--out", str(out), "--check"]) == 0
    assert "up to date" in capsys.readouterr().out


def test_cli_fails_on_violation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = tmp_path / "overrides.yaml"
    bad.write_text("actions:\n  ec2:DescribeInstances: [ec2:TerminateInstances]\n")
    monkeypatch.setattr("awsccr.policy.generator.OVERRIDES_PATH", bad)
    out = tmp_path / "policy.json"
    assert main(["gen-policy", "--out", str(out)]) == 1
    assert not out.exists()
    assert OVERRIDES_PATH.is_file()
