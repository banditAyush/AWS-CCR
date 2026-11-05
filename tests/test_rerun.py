"""Re-runs merge into a full run, so other triage items stay valid (D-096)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from awsccr.rerun import merge_run


def make_run(root: Path, name: str, checks: dict[str, str], calls: list[dict[str, Any]]) -> Path:
    run = root / name
    rows = []
    for cid, status in checks.items():
        out = f"{cid.lower()}/check"
        (run / out).mkdir(parents=True)
        (run / out / "all_resources.json").write_text(json.dumps({"from": name}))
        rows.append({"check_id": cid, "status": status, "output_path": out})
    (run / "summary.json").write_text(
        json.dumps({"run": {"client": "c"}, "checks": rows, "api_calls": {"not_logged": 1}})
    )
    (run / "operations.json").write_text(json.dumps({"operations": [{"op": name}]}))
    (run / "api_calls.json").write_text(json.dumps({"calls": calls}))
    (run / "iam_analysis.json").write_text("{}")
    return run


def call(op: str) -> dict[str, Any]:
    return {"outcome": "ok", "read_only": True, "account_id": "123456789012", "region": "r",
            "service": "iam", "operation": op, "pages": 1}  # fmt: skip


def test_merge_replaces_only_the_rerun_checks(tmp_path: Path) -> None:
    base = make_run(
        tmp_path / "runs",
        "20260101T000000Z",
        {"IAM-01": "VULNERABLE", "S3-01": "ERROR"},
        [call("GetUser")],
    )
    partial = make_run(
        tmp_path / "stage", "20260102T000000Z", {"S3-01": "NOT_VULNERABLE"}, [call("ListBuckets")]
    )
    merged = merge_run(base, partial)

    assert merged.parent == base.parent and merged.name == "20260102T000000Z"
    summary = json.loads((merged / "summary.json").read_text())
    assert [(r["check_id"], r["status"]) for r in summary["checks"]] == [
        ("IAM-01", "VULNERABLE"),
        ("S3-01", "NOT_VULNERABLE"),
    ]
    assert summary["status_counts"] == {"NOT_VULNERABLE": 1, "VULNERABLE": 1}
    assert summary["run"]["rerun"] == {"of": "20260101T000000Z", "checks": ["S3-01"]}
    assert json.loads((merged / "s3-01/check/all_resources.json").read_text())["from"] == (
        partial.name
    )
    assert json.loads((merged / "iam-01/check/all_resources.json").read_text())["from"] == base.name
    assert (merged / "iam_analysis.json").is_file()
    # Both runs' requests stay in the call log, and the dropped counts add up.
    calls = json.loads((merged / "api_calls.json").read_text())["calls"]
    assert [c["operation"] for c in calls] == ["GetUser", "ListBuckets"]
    assert summary["api_calls"]["total"] == 2 and summary["api_calls"]["not_logged"] == 2
    ops = json.loads((merged / "operations.json").read_text())["operations"]
    assert len(ops) == 2
    assert "S3-01" in (merged / "summary.csv").read_text()
    # The earlier run is untouched.
    assert json.loads((base / "summary.json").read_text())["checks"][1]["status"] == "ERROR"


def test_merge_never_overwrites_a_run_of_the_same_second(tmp_path: Path) -> None:
    base = make_run(tmp_path / "runs", "20260101T000000Z", {"IAM-01": "ERROR"}, [])
    partial = make_run(tmp_path / "stage", "20260101T000000Z", {"IAM-01": "VULNERABLE"}, [])
    assert merge_run(base, partial).name == "20260101T000001Z"
