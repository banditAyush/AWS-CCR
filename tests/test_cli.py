from __future__ import annotations

import pytest

from awsccr import cli
from awsccr.core.catalog import default_catalog
from awsccr.core.config import Settings
from awsccr.core.models import Scope
from tests.core.test_runner_e2e import Global, Regional, reg


def test_global_only_selection_rejects_regions() -> None:
    sel = [reg(Global(), scope=Scope.GLOBAL, module_name="unused_iam_groups")]
    with pytest.raises(cli.UsageError, match="global"):
        cli.resolve_region_request(sel, "us-east-1", Settings())
    assert cli.resolve_region_request(sel, None, Settings()) is None


def test_regional_requires_regions() -> None:
    sel = [reg(Regional())]
    with pytest.raises(cli.UsageError, match="--regions"):
        cli.resolve_region_request(sel, None, Settings())
    assert cli.resolve_region_request(sel, "a,b", Settings()) == ["a", "b"]
    assert cli.resolve_region_request(sel, "all", Settings()) == "all"
    assert cli.resolve_region_request(sel, None, Settings(regions=["x"])) == ["x"]


def test_mixed_selection_prints_note(capsys: pytest.CaptureFixture[str]) -> None:
    sel = [reg(Regional()), reg(Global(), scope=Scope.GLOBAL, module_name="unused_iam_groups")]
    assert cli.resolve_region_request(sel, "us-east-1", Settings()) == ["us-east-1"]
    assert "regions apply only to regional checks" in capsys.readouterr().err


def test_select_checks_errors() -> None:
    cat = default_catalog()
    regs = [reg(Regional())]
    with pytest.raises(cli.UsageError, match="unknown service"):
        cli.select_checks(cat, regs, ["nosuch"], [])
    with pytest.raises(cli.UsageError, match="unknown check"):
        cli.select_checks(cat, regs, [], ["ZZ-01"])
    with pytest.raises(cli.UsageError, match="not implemented"):
        cli.select_checks(cat, regs, [], ["EC2-01"])
    assert cli.select_checks(cat, regs, ["ec2"], ["imdsv2_not_enabled"]) == regs


def test_run_without_checks_fails_before_aws(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["run", "--client", "x", "--service", "s3", "--regions", "us-east-1"])
    assert rc == 2


def test_list_and_validate(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["list", "--service", "IAM"]) == 0
    out = capsys.readouterr().out
    assert "IAM-11" in out and "EC2-01" not in out
    assert cli.main(["validate"]) == 0
