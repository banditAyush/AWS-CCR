"""Retest diff between two runs (D-075)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from awsccr import cli, engagement
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.core.registry import RegisteredCheck
from awsccr.core.runner import AccountTarget, execute
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import mask_run
from awsccr.reporting.diff import (
    DIFF_CSV_COLUMNS,
    FIXED,
    GAP_CHECK_DISABLED,
    GAP_CHECK_ERROR,
    GAP_CHECK_MISSING,
    GAP_SCOPE,
    GAP_TASK_ERROR,
    GONE,
    NEW,
    NOT_RETESTED,
    REGRESSED,
    STILL_OPEN,
    RunDiff,
    diff_runs,
    resource_key,
    write_diff,
)
from awsccr.reporting.output import write_run
from awsccr.reporting.runio import load_run
from tests.helpers import make_entry

ACCT = "123456789012"
REGION = "us-east-1"


def res(
    rid: str,
    compliant: bool,
    *,
    arn: str | None = None,
    region: str | None = REGION,
    name: str | None = None,
    rtype: str = "instance",
    **extra: Any,
) -> dict[str, Any]:
    return {
        "resource_type": rtype,
        "resource_name": name or rid,
        "resource_id": rid,
        "resource_arn": f"arn:aws:ec2:{REGION}:{ACCT}:{rtype}/{rid}" if arn is None else arn,
        "account_id": ACCT,
        "region": region,
        "compliant": compliant,
        "reason": "ok" if compliant else f"{rid} is bad",
        "details": {},
        **extra,
    }


def write_hand_run(
    root: Path,
    name: str,
    checks: dict[str, dict[str, Any]],
    *,
    regions: list[str] | None = None,
    accounts: list[str] | None = None,
    disabled: list[str] | None = None,
    started_at: str = "2026-01-01T00:00:00Z",
) -> Path:
    """A run on disk in the real layout. ``checks``: id -> {status, resources, errors?, tasks?}."""
    run_dir = root / name
    regions = regions or [REGION]
    accounts = accounts or [ACCT]
    rows = []
    for check_id, spec in checks.items():
        rel = f"svc/{check_id.lower()}"
        resources = spec.get("resources", [])
        doc: dict[str, Any] = {
            "status": spec["status"],
            "errors": spec.get("errors", []),
            "resources": resources,
        }
        if "tasks" in spec:
            doc["tasks"] = spec["tasks"]
        folder = run_dir / rel
        folder.mkdir(parents=True)
        (folder / "all_resources.json").write_text(json.dumps(doc))
        rows.append(
            {
                "check_id": check_id,
                "check_title": f"Title {check_id}",
                "service": "EC2",
                "status": spec["status"],
                "severity": spec.get("severity", "Medium"),
                "automation": spec.get("automation", "automated"),
                "resources_vulnerable": sum(1 for r in resources if not r["compliant"]),
                "output_path": rel,
            }
        )
    summary = {
        "run": {
            "client": "acme",
            "accounts": [{"name": f"p{i}", "account_id": a} for i, a in enumerate(accounts)],
            "regions": regions,
            "started_at": started_at,
            "disabled_checks": disabled or [],
        },
        "checks": rows,
    }
    (run_dir / "summary.json").write_text(json.dumps(summary))
    return run_dir


def classes(diff: RunDiff) -> dict[tuple[str, str], str]:
    return {(r.check_id, r.identity["resource_id"]): r.cls for r in diff.resources}


def gaps(diff: RunDiff) -> dict[str, str]:
    return {r.identity["resource_id"]: r.gap for r in diff.resources if r.cls == NOT_RETESTED}


# ------------------------------------------------------------------ classification


def test_every_class(tmp_path: Path) -> None:
    base = write_hand_run(
        tmp_path,
        "base",
        {
            "EC2-01": {
                "status": "VULNERABLE",
                "resources": [
                    res("i-still", False),
                    res("i-fixed", False),
                    res("i-gone", False),
                    res("i-regress", True),
                    res("i-okok", True),
                ],
            }
        },
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-01": {
                "status": "VULNERABLE",
                "resources": [
                    res("i-still", False),
                    res("i-fixed", True),
                    res("i-regress", False),
                    res("i-new", False),
                    res("i-okok", True),
                ],
            }
        },
        started_at="2026-02-01T00:00:00Z",
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert classes(diff) == {
        ("EC2-01", "i-still"): STILL_OPEN,
        ("EC2-01", "i-fixed"): FIXED,
        ("EC2-01", "i-gone"): GONE,
        ("EC2-01", "i-regress"): REGRESSED,
        ("EC2-01", "i-new"): NEW,
    }
    assert diff.totals == {
        NEW: 1,
        REGRESSED: 1,
        STILL_OPEN: 1,
        NOT_RETESTED: 0,
        GONE: 1,
        FIXED: 1,
    }
    (check,) = diff.checks
    assert check.counts[FIXED] == 1 and check.base_status == check.head_status == "VULNERABLE"
    assert diff.warnings == []


def test_error_in_head_is_never_fixed(tmp_path: Path) -> None:
    base = write_hand_run(
        tmp_path,
        "base",
        {
            "EC2-01": {
                "status": "VULNERABLE",
                "resources": [res("i-a", False), res("i-b", False), res("i-c", False)],
            }
        },
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-01": {
                "status": "ERROR",
                "errors": [{"account_id": ACCT, "region": REGION, "message": "AccessDenied"}],
                # partial: i-a still vulnerable, i-b looks compliant, i-c missing
                "resources": [res("i-a", False), res("i-b", True), res("i-new", False)],
            }
        },
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert classes(diff) == {
        ("EC2-01", "i-a"): STILL_OPEN,
        ("EC2-01", "i-b"): NOT_RETESTED,
        ("EC2-01", "i-c"): NOT_RETESTED,
        ("EC2-01", "i-new"): NEW,
    }
    assert set(gaps(diff).values()) == {GAP_CHECK_ERROR}
    assert diff.checks[0].gap == GAP_CHECK_ERROR


def test_task_error_hidden_by_vulnerable_status(tmp_path: Path) -> None:
    """A VULNERABLE check can still have failed in one region: no fix claimed there."""
    base = write_hand_run(
        tmp_path,
        "base",
        {
            "EC2-01": {
                "status": "VULNERABLE",
                "resources": [res("i-east", False), res("i-west", False, region="eu-west-1")],
            }
        },
        regions=[REGION, "eu-west-1"],
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-01": {
                "status": "VULNERABLE",
                "errors": [{"account_id": ACCT, "region": "eu-west-1", "message": "throttled"}],
                "resources": [res("i-x", False), res("i-east", True)],
            }
        },
        regions=[REGION, "eu-west-1"],
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert classes(diff)[("EC2-01", "i-east")] == FIXED
    assert classes(diff)[("EC2-01", "i-west")] == NOT_RETESTED
    assert gaps(diff) == {"i-west": GAP_TASK_ERROR}


def test_missing_disabled_and_out_of_scope(tmp_path: Path) -> None:
    vuln = {"status": "VULNERABLE", "resources": [res("i-1", False)]}
    base = write_hand_run(
        tmp_path,
        "base",
        {
            "EC2-01": vuln,
            "EC2-02": {"status": "VULNERABLE", "resources": [res("i-2", False)]},
            "EC2-03": {
                "status": "VULNERABLE",
                "resources": [res("i-3", False, region="eu-west-1")],
            },
            "EC2-05": {
                "status": "VULNERABLE",
                "resources": [res("i-5", False, region="eu-west-1")],
            },
        },
        regions=[REGION, "eu-west-1"],
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-03": {"status": "NOT_APPLICABLE", "resources": []},
            # tasks say the head check only ran in us-east-1
            "EC2-05": {
                "status": "NOT_VULNERABLE",
                "resources": [],
                "tasks": [{"account_id": ACCT, "region": REGION, "status": "NOT_APPLICABLE"}],
            },
        },
        disabled=["EC2-02"],
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert gaps(diff) == {
        "i-1": GAP_CHECK_MISSING,
        "i-2": GAP_CHECK_DISABLED,
        "i-3": GAP_SCOPE,
        "i-5": GAP_SCOPE,
    }
    assert diff.totals[FIXED] == diff.totals[GONE] == 0
    text = "\n".join(diff.warnings)
    assert "regions only in base: eu-west-1" in text
    assert "disabled checks only in head: EC2-02" in text
    assert "checks only in base: EC2-01, EC2-02" in text


def test_account_scope_and_global_task(tmp_path: Path) -> None:
    other = "other-account"
    base_res = [res("bucket-a", False, arn="arn:aws:s3:::bucket-a", region="ap-south-1")]
    other_res = {**res("i-o", False), "account_id": other, "resource_arn": ""}
    base = write_hand_run(
        tmp_path,
        "base",
        {"S3-01": {"status": "VULNERABLE", "resources": [*base_res, other_res]}},
        accounts=[ACCT, other],
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "S3-01": {
                "status": "NOT_VULNERABLE",
                "resources": [
                    res("bucket-a", True, arn="arn:aws:s3:::bucket-a", region="ap-south-1")
                ],
                # global task (region None) covers buckets in any region
                "tasks": [{"account_id": ACCT, "region": None, "status": "NOT_VULNERABLE"}],
            }
        },
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert classes(diff) == {("S3-01", "bucket-a"): FIXED, ("S3-01", "i-o"): NOT_RETESTED}
    assert gaps(diff) == {"i-o": GAP_SCOPE}
    assert any(w.startswith("accounts only in base: other-account") for w in diff.warnings)


def test_arn_vs_composite_key(tmp_path: Path) -> None:
    a = res("i-1", False)
    b = res("i-1", False, arn="")
    assert resource_key(a) == ("arn", a["resource_arn"])
    assert resource_key(b) == ("id", ACCT, REGION, "instance", "i-1")
    # renamed resource keeps its ARN: same finding; composite key: name change irrelevant
    base = write_hand_run(
        tmp_path,
        "base",
        {
            "EC2-01": {"status": "VULNERABLE", "resources": [res("i-1", False, name="old")]},
            "EC2-02": {"status": "VULNERABLE", "resources": [res("i-2", False, arn="")]},
        },
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-01": {"status": "VULNERABLE", "resources": [res("i-1", False, name="new")]},
            "EC2-02": {
                "status": "NOT_VULNERABLE",
                "resources": [res("i-2", True, arn=""), res("i-2", True, arn="", region="x-1")],
            },
        },
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert classes(diff) == {("EC2-01", "i-1"): STILL_OPEN, ("EC2-02", "i-2"): FIXED}
    assert diff.by_class(STILL_OPEN)[0].identity["resource_name"] == "new"


def test_same_resource_is_separate_per_check(tmp_path: Path) -> None:
    r = res("i-1", False)
    base = write_hand_run(tmp_path, "base", {"EC2-01": {"status": "VULNERABLE", "resources": [r]}})
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-01": {"status": "VULNERABLE", "resources": [r]},
            "EC2-02": {"status": "VULNERABLE", "resources": [r]},
        },
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert classes(diff) == {("EC2-01", "i-1"): STILL_OPEN, ("EC2-02", "i-1"): NEW}
    assert "checks only in head: EC2-02" in diff.warnings


def test_mute_and_resource_severity_carried(tmp_path: Path) -> None:
    mute = {"rule": "accepted-1", "reason": "accepted risk"}
    base = write_hand_run(
        tmp_path,
        "base",
        {"EC2-01": {"status": "VULNERABLE", "resources": [res("i-f", False, severity="High")]}},
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-01": {
                "status": "VULNERABLE",
                "severity": "TBD",
                "resources": [res("i-m", False, mute=mute, severity="Low"), res("i-f", True)],
            }
        },
    )
    diff = diff_runs(load_run(base), load_run(head))
    new = diff.by_class(NEW)[0]
    assert new.muted and new.severity == "Low" and new.head and new.head["mute"] == mute
    assert diff.by_class(FIXED)[0].severity == "High"
    assert diff.muted_totals[NEW] == 1
    doc = diff.as_dict()
    (new_doc,) = [r for r in doc["resources"] if r["class"] == NEW]
    assert new_doc["head"]["mute"] == mute and new_doc["muted"] is True


def test_manual_review_head_is_not_retested(tmp_path: Path) -> None:
    base = write_hand_run(
        tmp_path, "base", {"EC2-01": {"status": "VULNERABLE", "resources": [res("i-1", False)]}}
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {"EC2-01": {"status": "MANUAL_REVIEW", "resources": [res("i-1", True)]}},
    )
    diff = diff_runs(load_run(base), load_run(head))
    assert classes(diff) == {("EC2-01", "i-1"): NOT_RETESTED}


# ------------------------------------------------------------------ writers


def test_writers_and_formula_guard(tmp_path: Path) -> None:
    evil = '=HYPERLINK("http://x")'
    base = write_hand_run(
        tmp_path, "base", {"EC2-01": {"status": "VULNERABLE", "resources": [res("i-1", False)]}}
    )
    head = write_hand_run(
        tmp_path,
        "head",
        {
            "EC2-01": {
                "status": "VULNERABLE",
                "resources": [res("i-1", False), res("i-2", False, name=evil, region=None)],
            }
        },
        regions=["eu-west-1"],
    )
    diff = diff_runs(load_run(base), load_run(head))
    out = write_diff(diff, tmp_path / "out")
    rows = list(csv.DictReader((out / "diff.csv").open()))
    assert list(rows[0]) == DIFF_CSV_COLUMNS
    evil_row = next(r for r in rows if r["resource_id"] == "i-2")
    assert evil_row["resource_name"] == "'" + evil
    assert evil_row["region"] == "global" and evil_row["class"] == NEW
    data = json.loads((out / "diff.json").read_text())
    assert data["totals"][NEW] == 1 and data["totals"][STILL_OPEN] == 1
    md = (out / "retest.md").read_text()
    assert md.index("## Scope warnings") < md.index("## Summary") < md.index("## NEW (1)")
    assert "regions only in head: eu-west-1" in md
    assert "### EC2-01 Title EC2-01" in md
    assert "\\=HYPERLINK" not in md and 'HYPERLINK("http://x")' in md
    with pytest.raises(FileExistsError, match="--force"):
        write_diff(diff, out)
    write_diff(diff, out, force=True)


# ------------------------------------------------------------------ CLI


def test_cli_base_head_and_out_refusal(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = write_hand_run(
        tmp_path, "base", {"EC2-01": {"status": "VULNERABLE", "resources": [res("i-1", False)]}}
    )
    head = write_hand_run(
        tmp_path, "head", {"EC2-01": {"status": "NOT_VULNERABLE", "resources": [res("i-1", True)]}}
    )
    assert cli.main(["diff", "--base", str(base), "--head", str(head)]) == 0
    out = head / "diff_vs_base"
    assert (out / "diff.json").is_file() and "FIXED: 1" in capsys.readouterr().out
    assert cli.main(["diff", "--base", str(base), "--head", str(head)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert cli.main(["diff", "--base", str(base), "--head", str(head), "--force"]) == 0
    assert cli.main(["diff", "--base", str(base)]) == 2
    assert cli.main(["diff"]) == 2
    assert cli.main(["diff", "--base", str(base), "--head", str(tmp_path / "nope")]) == 2


def test_cli_engagement_latest_vs_previous(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    eng = engagement.create(tmp_path / "eng", "Acme")
    runs = eng.path("runs") / "acme"
    assert cli.main(["diff", "--engagement", str(eng.root)]) == 2
    assert "at least two runs" in capsys.readouterr().err
    write_hand_run(runs, "20260101T000000Z", {"EC2-01": {"status": "VULNERABLE", "resources": []}})
    write_hand_run(
        runs,
        "20260201T000000Z",
        {"EC2-01": {"status": "VULNERABLE", "resources": [res("i-a", False)]}},
    )
    write_hand_run(
        runs,
        "20260301T000000Z",
        {"EC2-01": {"status": "NOT_VULNERABLE", "resources": [res("i-a", True)]}},
    )
    assert cli.main(["diff", "--engagement", str(eng.root)]) == 0
    out = eng.path("work") / "diffs" / "20260201T000000Z__20260301T000000Z"
    assert json.loads((out / "diff.json").read_text())["totals"][FIXED] == 1
    assert cli.main(["diff", "--engagement", str(eng.root), "--masked"]) == 2
    assert "masked runs" in capsys.readouterr().err
    assert cli.main(["diff", "--masked", "--base", "x", "--head", "y"]) == 2


# ------------------------------------------------------------------ real writers + masking


SCENARIO: dict[str, bool] = {}


class Toggle(Check):
    id = "EC2-04"
    instances: ClassVar[list[str]] = ["i-0aaaaaaaaaaaaaaa1", "i-0aaaaaaaaaaaaaaa2"]

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        for iid in self.instances:
            if iid in SCENARIO:
                result.add(
                    ctx.resource(
                        "instance",
                        name=f"web-{iid[-1]}",
                        id=iid,
                        arn=f"arn:aws:ec2:{ctx.region}:{ACCT}:instance/{iid}",
                        compliant=SCENARIO[iid],
                        reason="IMDSv2 required" if SCENARIO[iid] else "HttpTokens is optional",
                    )
                )
        return result


def real_run(session: AccountSession, out: Path, ts: str, scenario: dict[str, bool]) -> Path:
    SCENARIO.clear()
    SCENARIO.update(scenario)
    reg = RegisteredCheck(check=Toggle(), entry=make_entry("EC2-04"), module="x")
    result = execute([reg], [AccountTarget(session, [REGION])], client="Acme Corp")
    return write_run(result, out, timestamp=ts)


def test_real_writer_runs_and_masked_tokens_stable(session: AccountSession, tmp_path: Path) -> None:
    i1, i2 = Toggle.instances
    base = real_run(session, tmp_path / "runs", "20260101T000000Z", {i1: False})
    head = real_run(session, tmp_path / "runs", "20260201T000000Z", {i1: True, i2: False})
    raw = diff_runs(load_run(base), load_run(head))
    assert classes(raw) == {("EC2-04", i1): FIXED, ("EC2-04", i2): NEW}

    vault = tmp_path / "vault" / "token_map.json"
    m_base = mask_run(base, tmp_path / "masked", vault)
    m_head = mask_run(head, tmp_path / "masked", vault)
    assert m_base.problems == [] and m_head.problems == []
    masked = diff_runs(load_run(m_base.masked_dir), load_run(m_head.masked_dir))
    assert sorted(r.cls for r in masked.resources) == sorted(r.cls for r in raw.resources)
    fixed = masked.by_class(FIXED)[0]
    assert fixed.identity["resource_id"] != i1 and ACCT not in fixed.identity["resource_arn"]
    assert fixed.base and fixed.head  # same masked key found on both sides
    assert masked.warnings == []
