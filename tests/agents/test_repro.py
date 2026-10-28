"""Steps-to-reproduce commands: generated from code, read-only, complete (D-060)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from awsccr import cli, engagement
from awsccr.agents.repro import REPRO_PATH, build_catalog, cli_command, fill, load
from awsccr.agents.validate import command_problem
from awsccr.core.catalog import default_catalog
from awsccr.policy.generator import Operation


def test_every_check_has_read_only_commands() -> None:
    commands = load()
    for entry in default_catalog().active():
        assert commands.get(entry.check_id), entry.check_id
        for command in commands[entry.check_id]:
            assert command_problem(command) is None, (entry.check_id, command)


def test_committed_file_is_current() -> None:
    """Regenerate with `python scripts/build_repro.py` after changing checks."""
    data = yaml.safe_load(REPRO_PATH.read_text(encoding="utf-8"))
    assert data["generated"] == build_catalog()


def test_commands_follow_the_check_not_its_neighbours() -> None:
    catalog = build_catalog()
    assert not any("s3api" in c for c in catalog["LAMBDA-06"])
    assert any("get-credential-report" in c for c in catalog["IAM-01"])
    assert any("get-bucket-logging" in c for c in catalog["S3-03"])


def test_cli_command_shape() -> None:
    s3 = cli_command(Operation("s3", "get_bucket_logging"))
    assert (
        s3 == "aws s3api get-bucket-logging --bucket {bucket} --region {region} --profile {profile}"
    )
    assert cli_command(Operation("iam", "list_users")) == "aws iam list-users --profile {profile}"


def test_fill_placeholders() -> None:
    resource = {"resource_name": "S3-BUCKET-1", "resource_id": "S3-BUCKET-1",
                "resource_arn": "arn:aws:s3:::S3-BUCKET-1"}  # fmt: skip
    cmd = "aws s3api get-bucket-logging --bucket {bucket} --region {region} --profile {profile}"
    assert fill(cmd, resource, "eu-west-1") == (
        "aws s3api get-bucket-logging --bucket S3-BUCKET-1 --region eu-west-1 --profile {profile}"
    )
    arn_cmd = "aws wafv2 get-web-acl-for-resource --resource-arn {resource_arn} --profile {profile}"
    assert "arn:aws:s3:::S3-BUCKET-1" in fill(arn_cmd, resource, None)
    assert fill(cmd, None, None) == cmd


def test_ccr_repro(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    eng = engagement.create(tmp_path / "e", "Acme")
    run = eng.path("masked") / "20260101T000000Z"
    out = "s3/s3_bucket_server_access_logging_disabled"
    (run / out).mkdir(parents=True)
    doc = {"resources": [{"resource_name": "S3-BUCKET-1", "resource_id": "S3-BUCKET-1",
                          "region": "eu-west-1", "compliant": False}]}  # fmt: skip
    (run / out / "all_resources.json").write_text(json.dumps(doc))
    row = {"check_id": "S3-03", "check_title": "t", "service": "S3", "output_path": out}
    (run / "summary.json").write_text(json.dumps({"run": {}, "checks": [row]}))
    argv = ["agent", "--engagement", str(eng.root), "repro", "S3-03", "--resource", "S3-BUCKET-1"]
    assert cli.main(argv) == 0
    text = capsys.readouterr().out
    assert "get-bucket-logging --bucket S3-BUCKET-1 --region eu-west-1" in text
    assert cli.main([*argv[:-1], "S3-BUCKET-9"]) == 2


def test_cli_service_names_and_listing_first() -> None:
    """The AWS CLI calls AWS Config `configservice`; listing calls come before reads."""
    from awsccr.agents.repro import cli_name_problem, normalize_cli

    commands = [c for cmds in load().values() for c in cmds]
    assert not [c for c in commands if c.startswith(("aws config ", "aws codedeploy "))]
    assert load()["CONFIG-01"][0].startswith("aws configservice describe-configuration-")
    assert load()["NFW-01"][0].startswith("aws network-firewall list-firewalls")
    old = "aws config describe-delivery-channels --region ap-south-1 --profile {profile}"
    assert normalize_cli(old) == old.replace("aws config ", "aws configservice ")
    assert "aws configservice" in (cli_name_problem(old) or "")
    assert cli_name_problem("aws configservice describe-delivery-channels") is None
