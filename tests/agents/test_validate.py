"""Agent output schemas, validation and report rendering (D-059)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from awsccr import cli, engagement
from awsccr.agents.report import FIELD_ORDER, load_findings, render_markdown
from awsccr.agents.validate import command_problem, validate_work
from awsccr.privacy.tokens import TokenMap

RATINGS = [
    {"condition": "Bucket is public", "impact": "High", "likelihood": "High", "severity": "High"},
    {"condition": "Bucket is private", "impact": "Low", "likelihood": "Low", "severity": "Low"},
]


def check_doc(check_id: str, resources: list[str], ratings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "check": {"check_id": check_id, "rating_options": ratings},
        "resources": [
            {"resource_name": r, "resource_id": r, "resource_arn": f"arn:aws:s3:::{r}",
             "compliant": False, "reason": "x", "details": {"logging": False}}
            for r in resources
        ],
    }  # fmt: skip


@pytest.fixture
def eng(tmp_path: Path) -> engagement.Engagement:
    e = engagement.create(tmp_path / "acme", "Acme")
    run = e.path("masked") / "20260101T000000Z"
    rows = []
    for cid, sev, res, ratings in (
        ("S3-03", "TBD", ["S3-BUCKET-1", "S3-BUCKET-2"], RATINGS),
        ("IAM-07", "Medium", ["IAM-PASSWORD-POLICY-1"], []),
    ):
        out = f"{cid.lower()}/check"
        (run / out).mkdir(parents=True)
        (run / out / "all_resources.json").write_text(json.dumps(check_doc(cid, res, ratings)))
        rows.append({"check_id": cid, "severity": sev, "status": "VULNERABLE", "output_path": out})
    (run / "summary.json").write_text(json.dumps({"run": {}, "checks": rows}))
    tokens = TokenMap()
    tokens.token("acme-prod-logs", "s3-bucket")
    tokens.save(e.path("vault") / "token_map.json")
    (e.path("work") / "triage").mkdir()
    (e.path("report") / "findings").mkdir()
    return e


def triage(**over: Any) -> dict[str, Any]:
    base = {
        "check_id": "S3-03", "decision": "confirm", "rating_condition": "Bucket is public",
        "potential_impact": "High", "justification": "Bucket S3-BUCKET-1 has no access logging.",
        "evidence_refs": ["S3-BUCKET-1"], "confidence": "high",
    }  # fmt: skip
    return base | over


def finding(**over: Any) -> dict[str, Any]:
    base = {
        "check_id": "S3-03", "finding_title": "S3 server access logging disabled",
        "potential_impact": "High",
        "description": "Server access logging is disabled on the affected buckets.",
        "affected_parameters": ["LoggingEnabled = absent"],
        "affected_resources": ["S3-BUCKET-1"],
        "business_risk": "Unauthorised access to data could go unnoticed and uninvestigated.",
        "technical_risk": "No request-level audit trail exists for the bucket objects.",
        "remediation": "Enable server access logging to a dedicated log bucket.",
        "steps_to_reproduce": [
            {"description": "Read the bucket logging configuration.",
             "command": "aws s3api get-bucket-logging --bucket S3-BUCKET-1 --profile {profile}"},
        ],
    }  # fmt: skip
    return base | over


def write(eng: engagement.Engagement, folder: str, name: str, data: Any) -> None:
    (eng.root / folder / name).write_text(json.dumps(data))


def approve(eng: engagement.Engagement, **items: dict[str, Any]) -> None:
    (eng.path("work") / "approvals.json").write_text(json.dumps(items))


def test_valid_outputs_pass(eng: engagement.Engagement) -> None:
    write(eng, "work/triage", "S3-03.json", triage())
    write(eng, "work/triage", "IAM-07.json", triage(
        check_id="IAM-07", rating_condition=None, potential_impact="Medium",
        evidence_refs=["IAM-PASSWORD-POLICY-1"]))  # fmt: skip
    approve(eng, **{"S3-03": {"status": "approved", "rating_condition": "Bucket is public"}})
    write(eng, "report/findings", "S3-03.json", finding())
    write(eng, "work", "qa.json", {"items": [{"check_id": "S3-03", "verdict": "pass"}]})
    assert validate_work(eng) == []


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (triage(rating_condition="Something else"), "must be one of the check's rating rows"),
        (triage(potential_impact="Low"), "!= expected High"),
        (triage(evidence_refs=["S3-BUCKET-9"]), "not in the masked output"),
        (triage(decision="maybe"), "decision"),
        (triage(justification="short"), "justification"),
        (triage(extra_field=1), "extra_field"),
    ],
)
def test_bad_triage(eng: engagement.Engagement, data: dict[str, Any], expected: str) -> None:
    write(eng, "work/triage", "S3-03.json", data)
    assert any(expected in p for p in validate_work(eng)), validate_work(eng)


def test_findings_need_approval_and_safe_commands(eng: engagement.Engagement) -> None:
    write(eng, "report/findings", "S3-03.json", finding())
    assert any("no approved triage" in p for p in validate_work(eng))
    approve(eng, **{"S3-03": {"status": "approved", "rating_condition": "Bucket is private"}})
    assert any("!= approved Low" in p for p in validate_work(eng))
    approve(eng, **{"S3-03": {"status": "approved", "rating_condition": "Bucket is public"}})
    bad = finding(affected_resources=["S3-BUCKET-7"], steps_to_reproduce=[
        {"description": "Delete the bucket policy", "command": "aws s3api delete-bucket-policy"},
        {"description": "Chain commands", "command": "aws s3 ls; rm -rf ~"},
    ])  # fmt: skip
    write(eng, "report/findings", "S3-03.json", bad)
    problems = validate_work(eng)
    assert any("not a resource of this check" in p for p in problems)
    assert any("step 1 command is not a read-only" in p for p in problems)
    assert any("step 2 command contains shell operators" in p for p in problems)


def test_real_identifier_in_draft_is_caught(eng: engagement.Engagement) -> None:
    approve(eng, **{"S3-03": {"status": "approved", "rating_condition": "Bucket is public"}})
    write(eng, "report/findings", "S3-03.json", finding(
        description="Server access logging is disabled on acme-prod-logs."))  # fmt: skip
    problems = validate_work(eng)
    assert any("real identifier" in p for p in problems)
    assert all("acme-prod-logs" not in p for p in problems)


def test_command_rules() -> None:
    assert command_problem("aws ec2 describe-instances --region {region}") is None
    assert command_problem("aws iam get-account-password-policy") is None
    assert command_problem("aws s3 ls s3://S3-BUCKET-1") is None
    assert command_problem("aws ec2 terminate-instances --instance-ids i-1")
    assert command_problem("aws ec2 describe-instances | grep x")
    assert command_problem("curl http://example.com")


def test_render_report_field_order(eng: engagement.Engagement, tmp_path: Path) -> None:
    write(eng, "report/findings", "S3-03.json", finding())
    write(eng, "report/findings", "IAM-07.json", finding(
        check_id="IAM-07", potential_impact="Medium", finding_title="Weak password policy",
        affected_resources=["IAM-PASSWORD-POLICY-1"]))  # fmt: skip
    md = render_markdown(load_findings(eng))
    positions = [md.index(f"**{label}:**") for label in FIELD_ORDER]
    assert positions == sorted(positions)
    assert md.index("S3 server access logging") < md.index("Weak password policy")  # High first
    assert cli.main(["agent", "--engagement", str(eng.root), "render-report"]) == 0
    assert (eng.path("report") / "findings.md").read_text() == md


def test_cli_validate_work(eng: engagement.Engagement, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["agent", "--engagement", str(eng.root), "validate-work"]) == 0
    write(eng, "work/triage", "S3-03.json", triage(potential_impact="Low"))
    assert cli.main(["agent", "--engagement", str(eng.root), "validate-work"]) == 1
    assert "problem:" in capsys.readouterr().out


def test_api_service_names_do_not_block(eng: engagement.Engagement) -> None:
    """Old drafts with `aws config` are corrected when rendered and captured, not rejected."""
    approve(eng, **{"S3-03": {"status": "approved", "rating_condition": "Bucket is public"}})
    step = {
        "description": "Read the recorders.",
        "command": "aws config describe-delivery-channels",
    }
    write(eng, "report/findings", "S3-03.json", finding(steps_to_reproduce=[step]))
    assert validate_work(eng) == []
    md = render_markdown(load_findings(eng))
    assert "aws configservice describe-delivery-channels" in md and "aws config " not in md


def test_markdown_renders_agent_text_literally() -> None:
    from markdown_it import MarkdownIt

    from awsccr.agents.report import StepOutput
    from awsccr.agents.schemas import Finding

    steps = [{"description": f"Step {i}.", "command": f"aws iam get-user --user-name u{i}"}
             for i in range(1, 11)]  # fmt: skip
    steps[0] = {"description": "Add --user-name <user> for ayush_audience and *each* user.",
                "command": "aws iam list-mfa-devices --profile {profile}"}  # fmt: skip
    f = Finding.model_validate(finding(
        check_id="IAM-04", finding_title="Console users without MFA",
        description="Users a_b_c and <none> lack MFA.", steps_to_reproduce=steps))  # fmt: skip
    code = "$ aws iam get-user --user-name u10\n# captured\nfound ``` in output"

    def evidence(check_id: str, step: int) -> StepOutput | None:
        return StepOutput(code=code) if step == 10 else None

    html = MarkdownIt("commonmark").render(render_markdown([f], evidence))
    assert "&lt;user&gt; for ayush_audience and *each* user." in html
    assert "Users a_b_c and &lt;none&gt; lack MFA." in html
    assert "<code>aws iam list-mfa-devices --profile {profile}" in html  # commands are code
    assert html.count("<pre><code>") == 10  # every command, including step 10, is a code block
    assert "found ``` in output" in html  # a longer fence keeps backticks in the output intact
    ordered = html[html.index("<ol>") : html.index("</ol>")]
    assert ordered.count("<li>") == 10  # one list; fences did not break it
