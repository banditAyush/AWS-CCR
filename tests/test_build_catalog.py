"""Tests for scripts/build_catalog.py using a small synthetic tracker."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import build_catalog as bc
import openpyxl
import pytest

HEADERS = [
    "S. No.",
    "Service",
    "Test Case",
    "Condition",
    "Impact",
    "Likelihood",
    "Severity",
    "Remarks",
]


def make_tracker(path: Path, rows: list[list[Any]]) -> Path:
    wb = openpyxl.Workbook()
    wb.active.title = "Overview"
    ws = wb.create_sheet("Test Cases")
    ws.append(["AWS Config Review Test Cases", None, None, None, "Risk Rating"])
    ws.append(HEADERS)
    for row in rows:
        ws.append(row)
    wb.create_sheet("Sheet1").append(["ignored"])
    wb.save(path)
    return path


BASE_ROWS: list[list[Any]] = [
    # EC2: three test cases; first has condition rows with differing severity.
    [1, "EC2", "EBS Snapshot publicly accessible", "Encrypted", "Low", "Moderate", "Low", None],
    [None, None, None, "Not encrypted", "High", "High", "High", None],
    [2, None, "Unused EC2 Key Pairs", None, "High", "Low", "Low", None],
    # Blank S. No.; identical severities across condition rows -> applied.
    [None, None, "IMDSv2 not enabled", "Public", "High", "Low", "Low", None],
    [4, None, None, "Private", "Low", "Low", "Low", None],
    # IAM: Service forward-fill, manual remark, DO NOT REPORT on a condition row.
    [
        5,
        "IAM",
        "Root Account Access Keys Present",
        None,
        "Critical",
        "High",
        "Critical",
        "This check will need manual verification",
    ],
    [6, None, "Trail thing", "No external", "Medium", "Moderate", "Medium", None],
    [None, None, None, "External present", "None", "None", "N/A", "DO NOT REPORT"],
]


@pytest.fixture
def tracker(tmp_path: Path) -> Path:
    return make_tracker(tmp_path / "tracker.xlsx", BASE_ROWS)


def run(tracker: Path, catalog: Path) -> list[dict[str, str]]:
    assert bc.main(["--tracker", str(tracker), "--catalog", str(catalog), "--no-review"]) == 0
    with catalog.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def test_parse_forward_fills_service_and_groups_condition_rows(tracker: Path) -> None:
    parsed = bc.parse_tracker(tracker)
    assert [(c.service, c.title) for c in parsed.test_cases] == [
        ("EC2", "EBS Snapshot publicly accessible"),
        ("EC2", "Unused EC2 Key Pairs"),
        ("EC2", "IMDSv2 not enabled"),
        ("IAM", "Root Account Access Keys Present"),
        ("IAM", "Trail thing"),
    ]
    snap, keys, imds, _, _ = parsed.test_cases
    assert len(snap.rating_rows) == 2
    assert snap.source_row == 3
    # Test case without condition rows carries its rating on its own row.
    assert len(keys.rating_rows) == 1 and keys.rating_rows[0].condition is None
    assert keys.rating_rows[0].severity == "Low"
    # Blank S. No. on the test-case row, number on the condition row.
    assert imds.s_no is None and imds.stray_s_no == [(7, 4)]
    assert parsed.anomalies == []


def test_catalog_columns_ids_and_flags(tracker: Path, tmp_path: Path) -> None:
    rows = run(tracker, tmp_path / "catalog.csv")
    assert list(rows[0].keys()) == bc.COLUMNS
    by_id = {r["check_id"]: r for r in rows}
    assert list(by_id) == ["EC2-01", "EC2-02", "EC2-03", "IAM-01", "IAM-02"]
    assert by_id["EC2-01"]["severity"] == "TBD"
    assert by_id["EC2-02"]["severity"] == "Low"
    assert by_id["EC2-03"]["severity"] == "Low"  # identical across rows
    assert by_id["EC2-01"]["module_name"] == "ebs_snapshot_publicly_accessible"
    assert json.loads(by_id["EC2-01"]["rating_rows"]) == [
        {"condition": "Encrypted", "impact": "Low", "likelihood": "Moderate", "severity": "Low"},
        {"condition": "Not encrypted", "impact": "High", "likelihood": "High", "severity": "High"},
    ]
    assert by_id["IAM-01"]["automation"] == "partial"
    assert by_id["EC2-01"]["automation"] == "automated"
    assert by_id["IAM-02"]["report"] == "false"
    assert by_id["IAM-01"]["report"] == "true"
    assert by_id["EC2-01"]["scope"] == "regional"
    assert by_id["IAM-01"]["scope"] == "global"
    assert {r["retired"] for r in rows} == {"false"}
    assert {r["cis_reference"] for r in rows} == {""}


def test_ids_stable_across_runs_and_insertions(tracker: Path, tmp_path: Path) -> None:
    catalog = tmp_path / "catalog.csv"
    first = run(tracker, catalog)
    content = catalog.read_text(encoding="utf-8")
    assert run(tracker, catalog) == first
    assert catalog.read_text(encoding="utf-8") == content

    # Insert a new EC2 test case at the top: existing IDs must not move.
    new_rows = [
        [0, "EC2", "Brand new check", None, "Low", "Low", "Low", None],
        [None, None, *BASE_ROWS[0][2:]],
        *BASE_ROWS[1:],
    ]
    tracker2 = make_tracker(tmp_path / "tracker2.xlsx", new_rows)
    second = {r["title"]: r["check_id"] for r in run(tracker2, catalog)}
    for row in first:
        assert second[row["title"]] == row["check_id"]
    assert second["Brand new check"] == "EC2-04"


def test_removed_row_is_retired_and_id_never_reused(tracker: Path, tmp_path: Path) -> None:
    catalog = tmp_path / "catalog.csv"
    run(tracker, catalog)
    # Drop "Unused EC2 Key Pairs" (EC2-02) and add a new EC2 check.
    rows = [r for r in BASE_ROWS if r[2] != "Unused EC2 Key Pairs"]
    rows.insert(3, [9, None, "Another check", None, "Low", "Low", "Low", None])
    out = run(make_tracker(tmp_path / "t2.xlsx", rows), catalog)
    by_id = {r["check_id"]: r for r in out}
    assert by_id["EC2-02"]["retired"] == "true"
    assert by_id["EC2-02"]["title"] == "Unused EC2 Key Pairs"
    assert by_id["EC2-04"]["title"] == "Another check"
    # Running again keeps the retired row and does not reuse its ID.
    again = {r["check_id"]: r for r in run(make_tracker(tmp_path / "t3.xlsx", rows), catalog)}
    assert again["EC2-02"]["retired"] == "true"
    assert again["EC2-04"]["title"] == "Another check"


def test_derive_severity_rules() -> None:
    row = bc.RatingRow
    assert bc.derive_severity([row(None, "Low", "Low", "Low")]) == "Low"
    assert (
        bc.derive_severity([row("a", "Low", "Low", "Low"), row("b", "High", "Low", "Low")]) == "Low"
    )
    assert bc.derive_severity([row("a", "Low", "Low", "Low"), row("b", "H", "H", "High")]) == "TBD"
    assert bc.derive_severity([row(None, None, None, None)]) == "TBD"


def test_module_name_collision_is_suffixed(tmp_path: Path) -> None:
    rows: list[list[Any]] = [
        [1, "EC2", "Same Name!", None, "Low", "Low", "Low", None],
        [2, None, "Same name", None, "Low", "Low", "Low", None],
    ]
    out = run(make_tracker(tmp_path / "t.xlsx", rows), tmp_path / "c.csv")
    assert [r["module_name"] for r in out] == ["same_name", "same_name_2"]


def test_unknown_service_is_an_error(tmp_path: Path) -> None:
    rows: list[list[Any]] = [[1, "Mystery", "X", None, "Low", "Low", "Low", None]]
    with pytest.raises(ValueError, match="no ID prefix"):
        run(make_tracker(tmp_path / "t.xlsx", rows), tmp_path / "c.csv")


def test_master_tracker_untouched(tracker: Path, tmp_path: Path) -> None:
    before = tracker.read_bytes()
    run(tracker, tmp_path / "c.csv")
    assert tracker.read_bytes() == before


def test_real_catalog_matches_expectations() -> None:
    """The committed catalog: 189 checks, 44 services, expected flags."""
    with bc.DEFAULT_CATALOG.open(newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r["retired"] != "true"]
    assert len(rows) == 189
    assert len({r["service"] for r in rows}) == 44
    assert len({r["check_id"] for r in rows}) == 189
    by_title = {(r["service"], r["title"]): r for r in rows}
    for key in [
        ("EC2", "Sensitive Data in Instance User Data"),
        ("RDS", "Transport Encryption Disabled"),
        ("RDS", "RDS Instance Encryption"),
        ("AWS Lambda", "Function with Admin privileges"),
        ("AWS Lambda", "Lambda function unrestricted access/exposed"),
        ("AWS Lambda", "Lambda cross account access"),
    ]:
        assert by_title[key]["automation"] in {"partial", "manual"}, key
    assert [r["check_id"] for r in rows if r["report"] == "false"] == ["CT-05"]
    assert by_title[("IAM", "IAM Access Analyzer Disabled")]["scope"] == "regional"
    assert by_title[("IAM", "Root Account Usage Within Last 90 Days")]["scope"] == "global"
