"""Excel tracker report from a synthetic run directory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from openpyxl import load_workbook

from awsccr.cli import main
from awsccr.core.catalog import default_catalog
from awsccr.reporting.excel_tracker import (
    MASTER_PATH,
    affected_cell,
    sha256,
    verify_preserved,
    write_report,
)

ACCOUNT = "123456789012"


def resource(name: str, region: str | None = "us-east-1", account: str = ACCOUNT) -> dict[str, Any]:
    return {"resource_name": name, "resource_id": name, "account_id": account, "region": region}


def make_run(
    tmp_path: Path,
    checks: dict[str, tuple[str, list[dict[str, Any]]]],
    regions: list[str] | None = None,
    accounts: int = 1,
) -> Path:
    """Write summary.json plus each check's vulnerable_resources.json."""
    catalog = default_catalog()
    run_dir = tmp_path / "output" / "acme" / "20260101T000000Z"
    rows = []
    for check_id, (status, vulnerable) in checks.items():
        entry = catalog.get(check_id)
        assert entry is not None
        rel = f"{entry.service_slug}/{entry.module_name}"
        folder = run_dir / rel
        folder.mkdir(parents=True)
        (folder / "vulnerable_resources.json").write_text(json.dumps({"resources": vulnerable}))
        rows.append(
            {
                "check_id": check_id,
                "status": status,
                "report": "true" if entry.report else "false",
                "output_path": rel,
            }
        )
    summary = {
        "run": {
            "client": "acme",
            "accounts": [{"name": f"a{i}"} for i in range(accounts)],
            "regions": regions or ["us-east-1"],
        },
        "checks": rows,
    }
    (run_dir / "summary.json").write_text(json.dumps(summary))
    return run_dir


def row_of(check_id: str) -> int:
    entry = default_catalog().get(check_id)
    assert entry is not None and entry.source_row is not None
    return entry.source_row


def test_values_on_first_row_and_master_untouched(tmp_path: Path) -> None:
    before = sha256(MASTER_PATH)
    run = make_run(
        tmp_path,
        {
            "EC2-01": ("VULNERABLE", [resource("snap-a"), resource("snap-b")]),
            "IAM-03": ("NOT_VULNERABLE", []),
            "IAM-10": ("MANUAL_REVIEW", []),
            "IAM-11": ("ERROR", []),
            "EC2-11": ("NOT_APPLICABLE", []),
        },
    )
    result = write_report(run, default_catalog())
    assert sha256(MASTER_PATH) == before
    assert result.path == run / "AWS_Config_Review_acme_20260101T000000Z.xlsx"
    assert sorted(result.written) == ["EC2-01", "EC2-11", "IAM-03", "IAM-10", "IAM-11"]
    assert result.warnings == []

    ws = load_workbook(result.path)["Test Cases"]
    assert (ws["I2"].value, ws["J2"].value) == ("Status", "Affected Resources")
    r = row_of("EC2-01")
    assert (ws[f"I{r}"].value, ws[f"J{r}"].value) == ("Vulnerable", "snap-a\nsnap-b")
    assert ws[f"I{r + 1}"].value is None  # condition rows stay blank
    assert ws[f"I{row_of('IAM-03')}"].value == "Not Vulnerable"
    assert ws[f"I{row_of('IAM-10')}"].value == "Manual Review"
    assert ws[f"I{row_of('IAM-11')}"].value == "Error"
    assert ws[f"I{row_of('EC2-11')}"].value == "Not Applicable"
    assert ws[f"I{row_of('EC2-02')}"].value is None  # not run: blank
    assert ws["I2"].font.b and ws[f"J{r}"].alignment.wrap_text
    assert verify_preserved(MASTER_PATH, result.path) == []


def test_control_whose_serial_number_is_on_another_row(tmp_path: Path) -> None:
    """D-012: values go on the test-case row even when S. No. sits elsewhere."""
    ws = load_workbook(MASTER_PATH)["Test Cases"]
    entry = next(
        e
        for e in default_catalog().active()
        if e.source_row and ws[f"A{e.source_row}"].value in (None, "")
    )
    run = make_run(tmp_path, {entry.check_id: ("VULNERABLE", [resource("x")])})
    out = load_workbook(write_report(run, default_catalog()).path)["Test Cases"]
    assert out[f"C{entry.source_row}"].value  # the test-case row
    assert out[f"I{entry.source_row}"].value == "Vulnerable"


def test_do_not_report_flagged(tmp_path: Path) -> None:
    catalog = default_catalog()
    hidden = next(e for e in catalog.active() if not e.report)
    run = make_run(tmp_path, {hidden.check_id: ("VULNERABLE", [resource("t1")])})
    ws = load_workbook(write_report(run, catalog).path)["Test Cases"]
    assert ws[f"J{hidden.source_row}"].value == "DO NOT REPORT (catalog report=false)\nt1"


def test_multi_region_and_account_qualifiers(tmp_path: Path) -> None:
    run = make_run(
        tmp_path,
        {
            "EC2-04": (
                "VULNERABLE",
                [resource("web", "us-east-1"), resource("web", "eu-west-1", "other-account")],
            ),
            "IAM-04": ("VULNERABLE", [resource("bob", None)]),
        },
        regions=["us-east-1", "eu-west-1"],
        accounts=2,
    )
    ws = load_workbook(write_report(run, default_catalog()).path)["Test Cases"]
    assert ws[f"J{row_of('EC2-04')}"].value == (
        f"web [{ACCOUNT}/us-east-1]\nweb [other-account/eu-west-1]"
    )
    assert ws[f"J{row_of('IAM-04')}"].value == f"bob [{ACCOUNT}]"


def test_formula_like_names_stay_text(tmp_path: Path) -> None:
    run = make_run(tmp_path, {"EC2-06": ("VULNERABLE", [resource("=HYPERLINK(1)")])})
    ws = load_workbook(write_report(run, default_catalog()).path)["Test Cases"]
    cell = ws[f"J{row_of('EC2-06')}"]
    assert cell.value == "=HYPERLINK(1)" and cell.data_type == "s"


def test_truncation() -> None:
    names = [f"resource-{i:04d}" for i in range(100)]
    assert affected_cell(names[:3], limit=200) == "resource-0000\nresource-0001\nresource-0002"
    text = affected_cell(names, limit=100)
    assert len(text) <= 100
    kept = text.split("\n")[:-1]
    assert text.endswith(f"+{100 - len(kept)} more, see CSV")
    assert kept == names[: len(kept)]


def test_refuses_overwrite_and_master(tmp_path: Path) -> None:
    run = make_run(tmp_path, {"EC2-01": ("NOT_VULNERABLE", [])})
    write_report(run, default_catalog())
    with pytest.raises(FileExistsError):
        write_report(run, default_catalog())
    write_report(run, default_catalog(), force=True)
    with pytest.raises(ValueError, match="master"):
        write_report(run, default_catalog(), out=MASTER_PATH, force=True)


def test_unknown_check_is_a_warning(tmp_path: Path) -> None:
    run = make_run(tmp_path, {"EC2-01": ("VULNERABLE", [resource("a")])})
    summary = json.loads((run / "summary.json").read_text())
    summary["checks"].append({"check_id": "NOPE-01", "status": "VULNERABLE", "output_path": "x"})
    (run / "summary.json").write_text(json.dumps(summary))
    result = write_report(run, default_catalog())
    assert result.written == ["EC2-01"]
    assert any("NOPE-01" in w for w in result.warnings)


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(tmp_path, {"EC2-01": ("VULNERABLE", [resource("a")])})
    assert main(["report-excel", "--run", str(run)]) == 0
    assert "controls written: 1" in capsys.readouterr().out
    assert main(["report-excel", "--run", str(run)]) == 2  # exists
    assert main(["report-excel", "--run", str(tmp_path / "missing")]) == 2
