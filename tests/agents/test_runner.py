"""Structured mode: any model, same outputs and validation as Claude Code (D-062)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from awsccr import cli, engagement
from awsccr.agents import runner
from awsccr.agents.runner import RunnerError, extract_json, run_stage
from tests.agents.test_validate import RATINGS, check_doc, finding, triage

S3_CMD = "aws s3api get-bucket-logging --bucket S3-BUCKET-1 --region eu-west-1 --profile {profile}"


class Model:
    """A fake OpenAI-compatible server replying from a queue of JSON-able objects."""

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.bodies: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(json.loads(request.content))
        reply = self.replies.pop(0)
        text = reply if isinstance(reply, str) else json.dumps(reply)
        return httpx.Response(200, json={"model": "fake-1", "choices": [
            {"message": {"content": text}, "finish_reason": "stop"}]})  # fmt: skip

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)

    def prompt(self, i: int = -1) -> str:
        return "\n".join(m["content"] for m in self.bodies[i]["messages"])


@pytest.fixture
def eng(tmp_path: Path) -> engagement.Engagement:
    e = engagement.create(tmp_path / "acme", "Acme Corp")
    run = e.path("masked") / "20260101T000000Z"
    rows = []
    for cid, sev, status, res, ratings in (
        ("S3-03", "TBD", "VULNERABLE", ["S3-BUCKET-1", "S3-BUCKET-2"], RATINGS),
        ("IAM-07", "Medium", "VULNERABLE", ["IAM-PASSWORD-POLICY-1"], []),
        ("EC2-01", "High", "NOT_VULNERABLE", [], []),
    ):
        out = f"{cid.lower()}/check"
        (run / out).mkdir(parents=True)
        doc = check_doc(cid, res, ratings)
        for r in doc["resources"]:
            r["region"] = "eu-west-1"
        (run / out / "all_resources.json").write_text(json.dumps(doc))
        rows.append({"check_id": cid, "check_title": f"{cid} title", "service": cid[:3],
                     "severity": sev, "status": status, "output_path": out})  # fmt: skip
    (run / "summary.json").write_text(json.dumps({"run": {}, "checks": rows}))
    return e


def test_triage_retries_with_problems_then_writes(eng: engagement.Engagement) -> None:
    model = Model(  # items run in check ID order: IAM-07, then S3-03
        triage(
            check_id="IAM-07",
            rating_condition=None,
            potential_impact="Medium",
            evidence_refs=["IAM-PASSWORD-POLICY-1"],
        ),
        "Sure! Here it is: " + json.dumps(triage(potential_impact="Low")),  # wrong impact
        triage(),
    )
    results = run_stage(eng, "triage", "ollama", transport=model.transport)
    assert [(r.check_id, r.ok, r.attempts) for r in results] == [
        ("IAM-07", True, 1),
        ("S3-03", True, 2),
    ]
    assert (eng.path("work") / "triage" / "S3-03.json").is_file()
    assert "!= expected High" in model.prompt(2)  # the retry carried the problem
    assert "Structured mode" in model.bodies[0]["messages"][0]["content"]
    assert all("Acme" not in model.prompt(i) for i in range(3))
    lines = (eng.path("work") / "transcripts" / "triage-S3-03.jsonl").read_text().splitlines()
    assert [json.loads(x)["attempt"] for x in lines] == [1, 2]
    log = json.loads((eng.path("work") / "ai_runs.jsonl").read_text().splitlines()[-1])
    assert log["backend"] == "ollama" and log["succeeded"] == 2 and log["spec_sha256"]
    # Already triaged items are skipped unless redone.
    assert run_stage(eng, "triage", "ollama", transport=Model().transport) == []


def test_gives_up_after_three_attempts(eng: engagement.Engagement) -> None:
    model = Model("not json", "{}", triage(decision="maybe"))
    results = run_stage(eng, "triage", "ollama", checks=["S3-03"], transport=model.transport)
    assert not results[0].ok and results[0].attempts == 3
    assert not (eng.path("work") / "triage" / "S3-03.json").exists()


def test_cloud_backend_needs_permission(
    eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key-not-real")  # pragma: allowlist secret
    with pytest.raises(RunnerError, match="not allowed"):
        run_stage(eng, "triage", "openai", transport=Model().transport)
    assert cli.main(["ai", "--engagement", str(eng.root), "allow", "openai"]) == 0
    model = Model(triage(check_id="IAM-07", rating_condition=None,
                         potential_impact="Medium", evidence_refs=[]), triage())  # fmt: skip
    results = run_stage(engagement.load(eng.root), "triage", "openai", transport=model.transport)
    assert all(r.ok for r in results)
    assert cli.main(["ai", "--engagement", str(eng.root), "allow", "openai", "--revoke"]) == 0
    assert engagement.load(eng.root).meta["allowed_cloud_backends"] == []


def approve(eng: engagement.Engagement) -> None:
    (eng.path("work") / "triage").mkdir(exist_ok=True)
    (eng.path("work") / "triage" / "S3-03.json").write_text(json.dumps(triage()))
    (eng.path("work") / "approvals.json").write_text(json.dumps(
        {"S3-03": {"status": "approved", "rating_condition": "Bucket is public"}}))  # fmt: skip


def test_write_uses_only_listed_commands(eng: engagement.Engagement) -> None:
    approve(eng)
    listing = "aws s3api list-buckets --profile x"  # read-only, but not in the list
    invented = finding(steps_to_reproduce=[{"description": "List buckets", "command": listing}])
    good = finding(steps_to_reproduce=[{"description": "Check logging", "command": S3_CMD}])
    model = Model(invented, good)
    results = run_stage(eng, "write", "ollama", transport=model.transport)
    assert results[0].ok and results[0].attempts == 2
    assert S3_CMD in model.prompt(0)
    assert "not one of the listed commands" in model.prompt(1)
    assert (eng.path("report") / "findings" / "S3-03.json").is_file()


def test_write_refuses_unapproved(eng: engagement.Engagement) -> None:
    with pytest.raises(RunnerError, match="no approved triage"):
        run_stage(eng, "write", "ollama", checks=["S3-03"], transport=Model().transport)


def test_qa_cannot_pass_a_finding_with_problems(eng: engagement.Engagement) -> None:
    approve(eng)
    (eng.path("report") / "findings").mkdir(exist_ok=True)
    bad = finding(affected_resources=["S3-BUCKET-9"])
    (eng.path("report") / "findings" / "S3-03.json").write_text(json.dumps(bad))
    passed = {"check_id": "S3-03", "verdict": "pass", "issues": []}
    failed = {"check_id": "S3-03", "verdict": "fail", "issues": ["S3-BUCKET-9 is unknown"]}
    model = Model(passed, failed)
    results = run_stage(eng, "qa", "ollama", transport=model.transport)
    assert results[0].ok and results[0].attempts == 2
    assert "not a resource of this check" in model.prompt(0)
    qa = json.loads((eng.path("work") / "qa.json").read_text())
    assert qa["items"][0]["verdict"] == "fail"


def test_cli_run_and_backends(
    eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    model = Model("nope", "nope", "nope")
    real = runner.make_backend
    monkeypatch.setattr(runner, "make_backend", lambda c, transport=None: real(c, model.transport))
    argv = ["ai", "--engagement", str(eng.root)]
    assert cli.main([*argv, "run", "--stage", "triage", "--checks", "S3-03"]) == 1
    assert "FAILED after 3 attempt(s)" in capsys.readouterr().out
    assert cli.main([*argv, "backends"]) == 0
    assert "claude-code" in capsys.readouterr().out
    assert cli.main([*argv, "run", "--stage", "triage", "--backend", "claude-code"]) == 2


def test_extract_json() -> None:
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('{"a": 1}') == {"a": 1}
    with pytest.raises(ValueError):
        extract_json("no object")


def test_new_engagement_gets_backends_copy(eng: engagement.Engagement) -> None:
    assert (eng.root / "backends.yaml").is_file()
    assert "api_key:" not in (eng.root / "backends.yaml").read_text()


def mute_check(eng: engagement.Engagement, check_id: str) -> None:
    path = eng.path("masked") / "20260101T000000Z" / "summary.json"
    summary = json.loads(path.read_text())
    for row in summary["checks"]:
        if row["check_id"] == check_id:
            row |= {"resources_muted": 2, "fully_muted": True}
    path.write_text(json.dumps(summary))


def test_triage_skips_fully_muted_checks_unless_included(
    eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mute_check(eng, "S3-03")
    iam = triage(check_id="IAM-07", rating_condition=None, potential_impact="Medium",
                 evidence_refs=["IAM-PASSWORD-POLICY-1"])  # fmt: skip
    results = run_stage(eng, "triage", "ollama", transport=Model(iam).transport)
    assert [r.check_id for r in results] == ["IAM-07"]  # S3-03 is an accepted risk
    # Naming the check triages it.
    named = run_stage(
        eng, "triage", "ollama", checks=["S3-03"], transport=Model(triage()).transport
    )
    assert [r.ok for r in named] == [True]
    (eng.path("work") / "triage" / "S3-03.json").unlink()
    real = runner.make_backend
    reply = Model(triage())
    monkeypatch.setattr(runner, "make_backend", lambda c, transport=None: real(c, reply.transport))
    argv = ["ai", "--engagement", str(eng.root), "run", "--stage", "triage", "--backend", "ollama"]
    assert cli.main(argv) == 0
    assert "nothing to do" in capsys.readouterr().out
    assert cli.main([*argv, "--include-muted"]) == 0
    assert "S3-03" in capsys.readouterr().out
    assert (eng.path("work") / "triage" / "S3-03.json").is_file()


def test_redo_clears_what_the_old_output_justified(eng: engagement.Engagement) -> None:
    """A new triage voids its approval; a new finding voids its QA verdict (D-096)."""
    folder = eng.path("work") / "triage"
    folder.mkdir(exist_ok=True)
    (folder / "S3-03.json").write_text(json.dumps(triage(justification="The old decision text.")))
    (folder / "IAM-07.json").write_text(json.dumps(triage(check_id="IAM-07")))
    approvals = eng.path("work") / "approvals.json"
    keep = {"status": "approved", "rating_condition": "Bucket is public", "note": ""}
    approvals.write_text(json.dumps({"S3-03": keep, "IAM-07": {"status": "rejected"}}))

    results = run_stage(eng, "triage", "ollama", checks=["S3-03"],
                        transport=Model(triage()).transport)  # fmt: skip
    assert results[0].ok
    assert set(json.loads(approvals.read_text())) == {"IAM-07"}
    history = list((eng.path("work") / "history").glob("triage-S3-03-*.json"))
    assert len(history) == 1 and "old decision" in history[0].read_text()

    approvals.write_text(json.dumps({"S3-03": keep}))
    findings = eng.path("report") / "findings"
    findings.mkdir(exist_ok=True)
    (findings / "S3-03.json").write_text(json.dumps(finding(finding_title="The old title")))
    qa = eng.path("work") / "qa.json"
    qa.write_text(json.dumps({"items": [
        {"check_id": "S3-03", "verdict": "pass", "issues": []},
        {"check_id": "IAM-07", "verdict": "pass", "issues": []},
    ]}))  # fmt: skip
    steps = [{"description": "Check logging", "command": S3_CMD}]
    model = Model(finding(steps_to_reproduce=steps))
    results = run_stage(eng, "write", "ollama", checks=["S3-03"], transport=model.transport)
    assert results[0].ok, results[0].problems
    assert [i["check_id"] for i in json.loads(qa.read_text())["items"]] == ["IAM-07"]
    history = list((eng.path("work") / "history").glob("finding-S3-03-*.json"))
    assert len(history) == 1 and "The old title" in history[0].read_text()


def test_failed_redo_keeps_everything(eng: engagement.Engagement) -> None:
    folder = eng.path("work") / "triage"
    folder.mkdir(exist_ok=True)
    (folder / "S3-03.json").write_text(json.dumps(triage()))
    approvals = eng.path("work") / "approvals.json"
    approvals.write_text(json.dumps({"S3-03": {"status": "approved"}}))
    model = Model("not json", "{}", "nope")
    results = run_stage(eng, "triage", "ollama", checks=["S3-03"], transport=model.transport)
    assert not results[0].ok
    assert "S3-03" in json.loads(approvals.read_text())
    assert (folder / "S3-03.json").is_file()
