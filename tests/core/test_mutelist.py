"""Accepted-risk mutelist (D-077): validation, matching, run annotation, reports, masking."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from awsccr import cli
from awsccr.core.config import ChecksConfig
from awsccr.core.models import Resource, Status
from awsccr.core.mutelist import MutelistError, load_mutelist
from awsccr.core.postprocess import PostOptions
from awsccr.core.runner import AccountTarget, RunResult, execute
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import mask_run, verify
from awsccr.privacy.tokens import TokenMap
from awsccr.reporting.excel_tracker import load_run as load_tracker_run
from awsccr.reporting.output import write_run
from tests.core.test_runner_e2e import checks

TODAY = date(2026, 11, 1)
APPROVER = "Jane Approver"
REPO_EXAMPLE = Path(__file__).resolve().parents[2] / "config" / "mutelist.example.yaml"


def entry(**kw: object) -> dict[str, object]:
    base: dict[str, object] = {
        "check": "EC2-04",
        "resource": "i-1",
        "reason": "Client accepted risk, ticket SEC-123",
        "approved_by": APPROVER,
        "expires": "2027-03-31",
    }
    base.update(kw)
    return {k: v for k, v in base.items() if v is not None}


def write(tmp_path: Path, *entries: dict[str, object], raw: str | None = None) -> Path:
    path = tmp_path / "mutelist.yaml"
    path.write_text(raw if raw is not None else json.dumps(list(entries)))  # JSON is YAML
    return path


def run_with(session: AccountSession, mutelist: Path | None) -> RunResult:
    target = AccountTarget(session, ["us-east-1", "eu-west-1"])
    return execute(
        checks(),
        [target],
        client="Acme Corp",
        config=ChecksConfig(),
        post=PostOptions(mutelist_path=mutelist, today=TODAY),
    )


def ec2(run: RunResult) -> list[Resource]:
    outcome = next(o for o in run.outcomes if o.entry.check_id == "EC2-04")
    return list(outcome.resources)


# --------------------------------------------------------------------- validation


def test_example_file_is_valid() -> None:
    mutelist = load_mutelist(REPO_EXAMPLE)
    assert len(mutelist.entries) == 3 and len(mutelist.sha256) == 64


def test_empty_file_is_an_empty_list(tmp_path: Path) -> None:
    assert load_mutelist(write(tmp_path, raw="")).entries == ()


@pytest.mark.parametrize(
    ("bad", "message"),
    [
        (entry(reason=None), "missing required key(s): reason"),
        (entry(approved_by=""), "missing required key(s): approved_by"),
        (entry(expires=None), "missing required key(s): expires"),
        (entry(expires="31/03/2027"), "ISO date"),
        (entry(expires="2027-02-30"), "ISO date"),
        (entry(owner="me"), "unknown key(s): owner"),
        (entry(check="EC2-999"), "not in the checks catalog"),
        (entry(check="*", resource="*"), "would mute everything"),
        (entry(check="*", resource="**"), "would mute everything"),
        (entry(accounts="123456789012"), "'accounts' must be a non-empty list"),
        (entry(regions=[]), "'regions' must be a non-empty list"),
        (entry(reason="   "), "'reason' is required"),
    ],
)
def test_invalid_entries(tmp_path: Path, bad: dict[str, object], message: str) -> None:
    with pytest.raises(MutelistError, match="entry 1") as exc:
        load_mutelist(write(tmp_path, bad))
    assert message in str(exc.value)


def test_invalid_files(tmp_path: Path) -> None:
    with pytest.raises(MutelistError, match="YAML list"):
        load_mutelist(write(tmp_path, raw="check: EC2-04\n"))
    with pytest.raises(MutelistError, match="not valid YAML"):
        load_mutelist(write(tmp_path, raw="- [unclosed\n"))
    with pytest.raises(MutelistError, match="not a timestamp"):
        load_mutelist(write(tmp_path, raw="- {check: EC2-04, resource: x, reason: r, "
                            "approved_by: a, expires: 2027-03-31T10:00:00}\n"))  # fmt: skip
    with pytest.raises(MutelistError, match="cannot read"):
        load_mutelist(tmp_path / "missing.yaml")
    assert issubclass(MutelistError, ValueError)


def test_yaml_date_and_lowercase_check(tmp_path: Path) -> None:
    path = write(tmp_path, raw="- check: ec2-04\n  resource: i-1\n  reason: r\n"
                 "  approved_by: a\n  expires: 2027-03-31\n")  # fmt: skip
    (e,) = load_mutelist(path).entries
    assert e.check == "EC2-04" and e.expires == date(2027, 3, 31) and e.index == 1
    assert e.accounts == ("*",) and e.regions == ("*",)


def test_cli_rejects_invalid_mutelist_before_aws(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, entry(check="*", resource="*"))
    argv = ["run", "--profile", "nope", "--client", "c", "--check", "IAM-14", "--mutelist"]
    assert cli.main([*argv, str(path)]) == 2
    assert "would mute everything" in capsys.readouterr().err


# --------------------------------------------------------------------- matching


def resource(region: str | None, **kw: object) -> Resource:
    base: dict[str, object] = {
        "resource_type": "user",
        "name": "svc-deploy",
        "id": "svc-deploy",
        "account_id": "123456789012",
        "region": region,
        "compliant": False,
        "arn": "arn:aws:iam::123456789012:user/svc-deploy",
    }
    base.update(kw)
    return Resource(**base)  # type: ignore[arg-type]


def test_accounts_and_regions_filters_including_global(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        entry(check="IAM-14", resource="svc-*", regions=["global"]),
        entry(check="IAM-14", resource="svc-*", accounts=["0*"]),
        entry(check="IAM-14", resource="svc-*", regions=["eu-*"]),
        entry(check="IAM-14", resource="*:user/svc-deploy", accounts=["123456789012"]),
    )
    by_global, wrong_account, eu_only, by_arn = load_mutelist(path).entries
    assert by_global.matches("IAM-14", resource(None))
    assert not by_global.matches("IAM-14", resource("us-east-1"))
    assert not by_global.matches("IAM-07", resource(None))  # other check
    assert not wrong_account.matches("IAM-14", resource(None))
    assert eu_only.matches("IAM-14", resource("eu-west-1"))
    assert not eu_only.matches("IAM-14", resource(None))
    assert by_arn.matches("IAM-14", resource(None, name="", id="AIDAX"))  # ARN only
    assert not by_arn.matches("IAM-14", resource(None, arn="", name="x", id="x"))


# --------------------------------------------------------------------- run step


def test_no_mutelist_leaves_run_unchanged(session: AccountSession, tmp_path: Path) -> None:
    run = run_with(session, None)
    assert all(r.mute is None for r in ec2(run))
    assert "mutelist" not in run.summary_extras and run.check_extras == {}
    run_dir = write_run(run, tmp_path, timestamp="20260101T000000Z")
    doc = json.loads((run_dir / "ec2/imdsv2_not_enabled/all_resources.json").read_text())
    assert all("mute" not in r for r in doc["resources"])


def test_active_mute_partial(session: AccountSession, tmp_path: Path) -> None:
    run = run_with(session, write(tmp_path, entry(regions=["us-east-1"])))
    muted = [r for r in ec2(run) if r.mute]
    assert [(r.id, r.region) for r in muted] == [("i-1", "us-east-1")]
    assert muted[0].mute == {
        "reason": "Client accepted risk, ticket SEC-123",
        "approved_by": APPROVER,
        "expires": "2027-03-31",
        "entry": 1,
    }
    assert not muted[0].compliant
    outcome = next(o for o in run.outcomes if o.entry.check_id == "EC2-04")
    assert outcome.status is Status.VULNERABLE
    assert run.check_extras["EC2-04"] == {"resources_muted": 1, "fully_muted": False}
    block = run.summary_extras["mutelist"]
    assert block["entries"] == 1 and block["active"] == 1 and block["resources_muted"] == 1
    assert block["expired"] == [] and block["unused"] == []


def test_wildcard_check_specific_resource_full_mute_compliant_never_muted(
    session: AccountSession, tmp_path: Path
) -> None:
    # "i-*" also matches the compliant i-2 resources: they must stay unmuted.
    run = run_with(session, write(tmp_path, entry(check="*", resource="i-*")))
    resources = ec2(run)
    assert all(r.mute for r in resources if not r.compliant)
    assert all(r.mute is None for r in resources if r.compliant)
    assert run.check_extras == {"EC2-04": {"resources_muted": 2, "fully_muted": True}}
    status = {o.entry.check_id: o.status for o in run.outcomes}
    assert status["EC2-04"] is Status.VULNERABLE  # statuses never change


def test_expired_and_unused_entries(session: AccountSession, tmp_path: Path) -> None:
    path = write(
        tmp_path,
        entry(expires="2026-10-31"),  # expired yesterday
        entry(resource="web", expires="2026-11-01"),  # expires today: still active
        entry(check="IAM-14", resource="g"),  # g is compliant: matches nothing
    )
    run = run_with(session, path)
    assert {r.mute["entry"] for r in ec2(run) if r.mute} == {2}
    block = run.summary_extras["mutelist"]
    assert block["entries"] == 3 and block["active"] == 2
    assert block["expired"] == [
        {"entry": 1, "check": "EC2-04", "resource": "i-1", "expires": "2026-10-31"}
    ]
    assert [u["entry"] for u in block["unused"]] == [3]
    assert block["evaluated_on"] == "2026-11-01"


def test_first_matching_entry_wins(session: AccountSession, tmp_path: Path) -> None:
    path = write(tmp_path, entry(resource="web"), entry(resource="i-1"))
    run = run_with(session, path)
    assert {r.mute["entry"] for r in ec2(run) if r.mute} == {1}
    assert [u["entry"] for u in run.summary_extras["mutelist"]["unused"]] == [2]


def test_invalid_mutelist_in_run_is_recorded_not_hidden(
    session: AccountSession, tmp_path: Path
) -> None:
    run = run_with(session, write(tmp_path, entry(check="EC2-999")))
    assert all(r.mute is None for r in ec2(run))
    (error,) = run.summary_extras["postprocess_errors"]
    assert "MutelistError" in error["error"]


# --------------------------------------------------------------------- outputs


@pytest.fixture
def written(session: AccountSession, tmp_path: Path) -> Path:
    run = run_with(session, write(tmp_path, entry(resource="web")))
    return write_run(run, tmp_path / "runs", timestamp="20261101T000000Z")


def test_end_to_end_output_and_excel(written: Path) -> None:
    summary = json.loads((written / "summary.json").read_text())
    row = next(c for c in summary["checks"] if c["check_id"] == "EC2-04")
    assert row["status"] == "VULNERABLE" and row["resources_vulnerable"] == 2
    assert row["resources_muted"] == 2 and row["fully_muted"] is True
    assert summary["mutelist"]["resources_muted"] == 2
    other = next(c for c in summary["checks"] if c["check_id"] == "IAM-14")
    assert "resources_muted" not in other

    vuln = json.loads((written / "ec2/imdsv2_not_enabled/vulnerable_resources.json").read_text())
    assert all(r["mute"]["approved_by"] == APPROVER for r in vuln["resources"])

    _, controls = load_tracker_run(written)
    control = next(c for c in controls if c.check_id == "EC2-04")
    assert control.status == "VULNERABLE"
    assert sorted(control.affected) == [
        "web [eu-west-1] (accepted risk until 2027-03-31)",
        "web [us-east-1] (accepted risk until 2027-03-31)",
    ]


def test_masked_copy_drops_free_text(written: Path, tmp_path: Path) -> None:
    map_path = tmp_path / "vault" / "token_map.json"
    result = mask_run(written, tmp_path / "masked", map_path)
    assert result.problems == []
    text = "\n".join(p.read_text() for p in result.masked_dir.rglob("*") if p.is_file())
    assert APPROVER not in text and "SEC-123" not in text
    doc = json.loads((result.masked_dir / "ec2/imdsv2_not_enabled/all_resources.json").read_text())
    mutes = [r["mute"] for r in doc["resources"] if "mute" in r]
    assert mutes and all(m == {"entry": 1, "expires": "2027-03-31"} for m in mutes)
    summary = json.loads((result.masked_dir / "summary.json").read_text())
    assert summary["mutelist"]["resources_muted"] == 2

    # verify catches a masked copy that still carries the approver.
    path = result.masked_dir / "ec2/imdsv2_not_enabled/all_resources.json"
    doc["resources"][0]["mute"]["approved_by"] = "someone"
    path.write_text(json.dumps(doc))
    problems = verify(result.masked_dir, TokenMap.load(map_path))
    assert any("accepted-risk free text" in p for p in problems)
