"""AI review page: models, approvals, findings preview and export (D-063)."""

from __future__ import annotations

import json
import os
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.agents import runner, workfiles
from awsccr.agents.validate import load_approvals, validate_work
from awsccr.privacy.mask import Masker
from awsccr.privacy.tokens import TokenMap
from awsccr.web.app import create_app
from awsccr.web.state import Job
from tests.agents.test_runner import S3_CMD, Model
from tests.agents.test_runner import eng as eng  # fixture re-export
from tests.agents.test_validate import check_doc, finding, triage

REAL_BUCKET = "acme-prod-logs"


@pytest.fixture
def client(eng: engagement.Engagement) -> TestClient:
    tokens = TokenMap()
    assert tokens.token(REAL_BUCKET, "s3-bucket") == "S3-BUCKET-1"
    tokens.save(eng.path("vault") / "token_map.json")
    eng.save_meta(scope={"profile": "client-audit", "account_id": "1" * 12})
    return TestClient(create_app(eng.root.parent), follow_redirects=False)


def post(tc: TestClient, url: str, **data: Any) -> Any:
    return tc.post(url, data={"csrf": tc.app.state.ccr.csrf_token, **data})  # type: ignore[attr-defined]


def test_page_lists_backends_and_readiness(client: TestClient) -> None:
    page = client.get("/e/acme/ai").text
    assert "verified: no real identifiers" in page
    assert "Set up agent team" in page and "cd " in page
    assert 'id="step-triage"' in page and "Run triage" in page
    assert "ollama" in page and "gemini" in page and "not allowed" in page
    assert "No triage yet" in page and "No findings drafted yet" in page
    assert REAL_BUCKET not in page


def test_init_and_allow(client: TestClient, eng: engagement.Engagement) -> None:
    assert post(client, "/e/acme/ai/init").status_code == 303
    assert (eng.root / ".claude" / "manifest.json").is_file()
    post(client, "/e/acme/ai/allow", name="gemini", allow="1")
    assert engagement.load(eng.root).meta["allowed_cloud_backends"] == ["gemini"]
    post(client, "/e/acme/ai/allow", name="gemini", allow="0")
    assert engagement.load(eng.root).meta["allowed_cloud_backends"] == []
    r = post(client, "/e/acme/ai/allow", name="ollama", allow="1")
    assert "err=" in r.headers["location"]  # local backends need no permission


def test_run_stage_from_ui(
    client: TestClient, eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = post(client, "/e/acme/ai/run", stage="triage", backend="openai")
    assert "not+allowed" in r.headers["location"] or "not%20allowed" in r.headers["location"]
    model = Model(
        triage(
            check_id="IAM-07",
            rating_condition=None,
            potential_impact="Medium",
            evidence_refs=["IAM-PASSWORD-POLICY-1"],
        ),
        triage(),
    )
    real = runner.make_backend
    monkeypatch.setattr(runner, "make_backend", lambda c, transport=None: real(c, model.transport))
    assert post(client, "/e/acme/ai/run", stage="triage", backend="ollama").status_code == 303
    job = client.app.state.ccr.ai_jobs["acme"]  # type: ignore[attr-defined]
    for _ in range(200):
        if job.status != "running":
            break
        time.sleep(0.05)
    assert job.status == "done", job.events
    assert "Done: 2 written, 0 failed." in job.events
    assert "Done: 2 written" in client.get("/e/acme/ai/events").text
    page = client.get("/e/acme/ai").text
    assert "2 waiting for you" in page and "Approve all pending confirms" in page


def write_triage(eng: engagement.Engagement) -> None:
    folder = eng.path("work") / "triage"
    folder.mkdir(exist_ok=True)
    (folder / "S3-03.json").write_text(json.dumps(triage()))


def test_approvals(client: TestClient, eng: engagement.Engagement) -> None:
    write_triage(eng)
    page = client.get("/e/acme/ai").text
    assert "Bucket is public" in page and "1 waiting for you" in page
    post(client, "/e/acme/ai/approve", check_id="S3-03", status="approved",
         rating_condition="Bucket is private", note="client confirmed")  # fmt: skip
    data = json.loads((eng.path("work") / "approvals.json").read_text())
    assert data["S3-03"]["rating_condition"] == "Bucket is private"
    assert data["S3-03"]["note"] == "client confirmed"
    r = post(client, "/e/acme/ai/approve", check_id="S3-03", status="maybe")
    assert "err=" in r.headers["location"]
    r = post(client, "/e/acme/ai/approve", check_id="EC2-01", status="approved")
    assert "err=" in r.headers["location"]  # no triage for it
    (eng.path("work") / "approvals.json").unlink()
    post(client, "/e/acme/ai/approve-all")
    data = json.loads((eng.path("work") / "approvals.json").read_text())
    sha = data["S3-03"].pop("triage_sha")
    assert sha == workfiles.triage_sha(eng, "S3-03")
    assert data["S3-03"] == {"status": "approved", "rating_condition": "Bucket is public",
                             "potential_impact": None, "note": ""}  # fmt: skip


def test_findings_preview_and_export(client: TestClient, eng: engagement.Engagement) -> None:
    write_triage(eng)
    post(client, "/e/acme/ai/approve-all")
    (eng.path("report") / "findings").mkdir(exist_ok=True)
    steps = [{"description": "Check logging", "command": S3_CMD}]
    (eng.path("report") / "findings" / "S3-03.json").write_text(
        json.dumps(finding(steps_to_reproduce=steps))
    )
    masked = client.get("/e/acme/ai").text
    assert "S3-BUCKET-1" in masked and REAL_BUCKET not in masked and "QA pending" in masked
    real = client.get("/e/acme/ai?real=1").text
    assert REAL_BUCKET in real and "--profile client-audit" in real

    (eng.path("work") / "qa.json").write_text(json.dumps({"items": [
        {"check_id": "S3-03", "verdict": "pass", "issues": []}]}))  # fmt: skip
    r = post(client, "/e/acme/ai/export")
    assert "Exported" in r.headers["location"], r.headers["location"]
    exports = sorted(eng.path("exports").iterdir())
    md = next(p for p in exports if p.suffix == ".md").read_text()
    assert REAL_BUCKET in md and "S3-BUCKET-1" not in md and "{profile}" not in md
    with zipfile.ZipFile(next(p for p in exports if p.suffix == ".zip")) as zf:
        assert {"findings.md", "findings/S3-03.json", "approvals.json"} <= set(zf.namelist())
    # The masked working copy keeps tokens.
    assert REAL_BUCKET not in (eng.path("report") / "findings.md").read_text()


def test_export_refuses_invalid_work(client: TestClient, eng: engagement.Engagement) -> None:
    (eng.path("report") / "findings").mkdir(exist_ok=True)
    (eng.path("report") / "findings" / "S3-03.json").write_text(json.dumps(finding()))
    r = post(client, "/e/acme/ai/export")
    assert "validation" in r.headers["location"]
    page = client.get(r.headers["location"]).text
    card = page[page.index('id="final"') : page.index('id="agent"')]
    assert "validation problem(s)" in card and "see the problems" in card  # shown where it lands
    assert 'id="export-problems"' in card and "problem(s) blocking export" in card
    assert not any(Path(eng.path("exports")).iterdir())


def test_final_report_card_downloads_and_capture(
    client: TestClient,
    eng: engagement.Engagement,
    session: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    from awsccr import evidence
    from awsccr.core.config import Target
    from awsccr.web.state import Access

    write_triage(eng)
    post(client, "/e/acme/ai/approve-all")
    (eng.path("report") / "findings").mkdir(exist_ok=True)
    steps = [{"description": "Check logging", "command": S3_CMD}]
    (eng.path("report") / "findings" / "S3-03.json").write_text(
        json.dumps(finding(steps_to_reproduce=steps))
    )
    page = client.get("/e/acme/ai").text
    assert 'id="final"' in page and "Export anyway (1 not QA-passed)" in page
    assert "Connect and confirm AWS access" in page
    assert post(client, "/e/acme/ai/evidence").headers["location"] == "/e/acme/access"

    calls: list[list[str]] = []

    def fake_cli(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, '{"LoggingEnabled": {}}', "")

    monkeypatch.setattr(evidence, "run_aws", fake_cli)
    state = client.app.state.ccr  # type: ignore[attr-defined]
    state.access["acme"] = Access(Target(name="test"), session, {"Account": "1" * 12}, True)
    assert post(client, "/e/acme/ai/evidence").headers["location"] == "/e/acme/ai#job"
    job = state.ai_jobs["acme"]
    for _ in range(200):
        if job.status != "running":
            break
        time.sleep(0.05)
    assert job.status == "done", job.events
    assert calls and REAL_BUCKET in calls[0]
    assert "evidence 1/1" in client.get("/e/acme/ai").text

    r = post(client, "/e/acme/ai/export")
    assert "preview=findings_" in r.headers["location"]
    page = client.get(r.headers["location"]).text
    assert "Copy all" in page and "LoggingEnabled" in page and REAL_BUCKET in page
    downloads = client.get("/e/acme/downloads").text
    assert "Final report" in downloads and "findings_" in downloads and "latest" in downloads


# --------------------------------------------------------------------- GUI fixes (D-096)


def write_finding(eng: engagement.Engagement, **over: Any) -> Path:
    write_triage(eng)
    folder = eng.path("report") / "findings"
    folder.mkdir(exist_ok=True)
    path = folder / "S3-03.json"
    path.write_text(json.dumps(finding(**over)))
    return path


def edit_form(**over: Any) -> dict[str, Any]:
    base = finding()
    form = {k: base[k] for k in ("finding_title", "potential_impact", "description",
                                 "business_risk", "technical_risk", "remediation")}  # fmt: skip
    form |= {
        "affected_parameters": "LoggingEnabled = absent\n\n",
        "affected_resources": "S3-BUCKET-1\n",
        "step_description": ["Read the bucket logging configuration.", ""],
        "step_command": [base["steps_to_reproduce"][0]["command"], ""],
    }
    return form | over


def test_edit_finding_keeps_history_and_clears_qa(
    client: TestClient, eng: engagement.Engagement
) -> None:
    path = write_finding(eng)
    post(client, "/e/acme/ai/approve-all")
    qa = eng.path("work") / "qa.json"
    qa.write_text(json.dumps({"items": [{"check_id": "S3-03", "verdict": "pass", "issues": []}]}))
    form = client.get("/e/acme/ai/finding/S3-03/edit").text
    assert "S3 server access logging disabled" in form and 'name="step_command"' in form

    r = post(client, "/e/acme/ai/finding/S3-03/edit", **edit_form(finding_title="A better title"))
    assert r.status_code == 303 and "QA" in r.headers["location"]
    saved = json.loads(path.read_text())
    assert saved["finding_title"] == "A better title"
    assert saved["affected_parameters"] == ["LoggingEnabled = absent"]
    assert len(saved["steps_to_reproduce"]) == 1  # the blank row was dropped
    assert json.loads(qa.read_text())["items"] == []
    assert list((eng.path("work") / "history").glob("finding-S3-03-*.json"))


@pytest.mark.parametrize(
    ("over", "expected"),
    [
        ({"finding_title": f"Logging off on {REAL_BUCKET}"}, "real identifier"),
        ({"description": "See account 123456789012 for this problem."}, "account ID"),
        ({"step_command": ["aws s3api delete-bucket --bucket S3-BUCKET-1", ""]}, "read-only"),
        ({"step_command": ["aws s3 ls; rm -rf /", ""]}, "shell operators"),
        ({"affected_resources": "S3-BUCKET-99"}, "not a resource of this check"),
        ({"potential_impact": "Low"}, "!= approved"),
        ({"description": "short"}, "description"),
    ],
)
def test_edit_refuses_bad_findings_and_keeps_the_text(
    client: TestClient, eng: engagement.Engagement, over: dict[str, Any], expected: str
) -> None:
    path = write_finding(eng)
    post(client, "/e/acme/ai/approve-all")
    before = path.read_text()
    r = post(client, "/e/acme/ai/finding/S3-03/edit", **edit_form(**over))
    assert r.status_code == 200 and "Not saved" in r.text and expected in r.text
    assert path.read_text() == before
    assert not (eng.path("work") / "history").exists()


def test_remove_finding_moves_it_to_history(client: TestClient, eng: engagement.Engagement) -> None:
    path = write_finding(eng)
    post(client, "/e/acme/ai/approve", check_id="S3-03", status="rejected")
    page = client.get("/e/acme/ai").text
    assert "This blocks export" in page and "no approved triage" in page
    assert "Redraft" not in page  # the runner would refuse a rejected item
    assert "export" in post(client, "/e/acme/ai/export").headers["location"].lower()

    assert post(client, "/e/acme/ai/finding/S3-03/remove").status_code == 303
    assert not path.exists()
    assert list((eng.path("work") / "history").glob("finding-S3-03-*.json"))
    assert "This blocks export" not in client.get("/e/acme/ai").text


@pytest.mark.parametrize("bad", ["..%2F..%2Fx", "s3-03", "S3-3"])
def test_finding_routes_refuse_other_paths(client: TestClient, bad: str) -> None:
    assert client.get(f"/e/acme/ai/finding/{bad}/edit").status_code == 404
    assert post(client, f"/e/acme/ai/finding/{bad}/remove").status_code == 404


def test_redo_buttons_run_only_that_check(
    client: TestClient, eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_finding(eng)
    post(client, "/e/acme/ai/approve-all")
    page = client.get("/e/acme/ai").text
    assert "Re-triage" in page and "Redraft" in page and "Re-run QA" in page
    seen: list[Any] = []

    def fake(state: Any, slug: str, e: Any, stage: str, backend: str, *rest: Any) -> None:
        seen.append((stage, backend, *rest))

    monkeypatch.setattr("awsccr.web.app.start_ai_job", fake)
    assert post(client, "/e/acme/ai/run", stage="write", backend="ollama",
                check_id="S3-03").status_code == 303  # fmt: skip
    post(client, "/e/acme/ai/run", stage="triage", backend="ollama", include_muted="1")
    assert seen == [("write", "ollama", ["S3-03"], False), ("triage", "ollama", None, True)]
    r = post(client, "/e/acme/ai/run", stage="write", backend="ollama", check_id="../x")
    assert r.status_code == 400
    r = post(client, "/e/acme/ai/run", stage="write", backend="openai", check_id="S3-03")
    assert "not" in r.headers["location"] and "allowed" in r.headers["location"]
    assert len(seen) == 2


def test_backends_editor(client: TestClient, eng: engagement.Engagement) -> None:
    path = eng.root / "backends.yaml"
    before = path.read_text()
    assert "Edit model settings" in client.get("/e/acme/ai").text
    fake_local = before.replace("data_location: cloud\n    temperature: null  # some",
                                "data_location: local\n    temperature: null  # some")  # fmt: skip
    assert fake_local != before
    for bad in ("backends: [\n", before.replace("seed: 7", "api_key: x", 1), fake_local):
        r = post(client, "/e/acme/ai/backends", text=bad)
        assert "not%20saved" in r.headers["location"] or "not+saved" in r.headers["location"]
        assert path.read_text() == before
    changed = before.replace("qwen2.5:14b-instruct", "llama3:8b")
    r = post(client, "/e/acme/ai/backends", text=changed)
    assert "saved" in r.headers["location"] and "not" not in r.headers["location"]
    assert path.read_text() == changed
    assert "llama3:8b" in client.get("/e/acme/ai").text


def test_rerun_needs_confirmed_access_and_valid_ids(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "Connect and confirm AWS access" in client.get("/e/acme/ai").text
    assert "/access" in post(client, "/e/acme/ai/rerun", checks="IAM-07").headers["location"]
    state = client.app.state.ccr  # type: ignore[attr-defined]

    class Fake:
        confirmed = True
        org = None
        identity = {"Account": "123456789012"}  # noqa: RUF012

    state.access["acme"] = Fake()
    seen: list[Any] = []
    monkeypatch.setattr("awsccr.web.app.start_rerun_job", lambda s, slug, e, ids: seen.append(ids))
    assert "err=" in post(client, "/e/acme/ai/rerun", checks="").headers["location"]
    assert "err=" in post(client, "/e/acme/ai/rerun", checks="bad id!").headers["location"]
    assert post(client, "/e/acme/ai/rerun", checks="s3-03, IAM-07 s3-03").status_code == 303
    assert seen == [["IAM-07", "S3-03"]]


# --------------------------------------------------------------------- agent team (D-096)


def test_agent_card_and_gates(
    client: TestClient, eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    from awsccr.agents import claude_session as cs

    monkeypatch.setattr(cs, "auth_status", lambda fresh=False: {
        "installed": True, "logged_in": True, "plan": "pro", "method": "claude.ai"})  # fmt: skip
    started: list[Any] = []
    monkeypatch.setattr(
        "awsccr.web.app.start_agent_job", lambda s, slug, e, phase, prompt: started.append(phase)
    )
    page = client.get("/e/acme/ai").text
    assert "Logged in · pro plan" in page and "Not allowed for this client" in page

    r = post(client, "/e/acme/ai/agent/run", phase="analyse")  # not allowed for this client yet
    assert "err=" in r.headers["location"] and not started
    assert post(client, "/e/acme/ai/agent/run", phase="other").status_code == 400
    post(client, "/e/acme/ai/allow", name="claude-code", allow="1")
    assert "Allowed for this client" in client.get("/e/acme/ai").text
    assert post(client, "/e/acme/ai/agent/run", phase="analyse").status_code == 303
    assert started == ["analyse"]

    # The approval gate is checked by the server, not only by the disabled button.
    write_triage(eng)
    r = post(client, "/e/acme/ai/agent/run", phase="draft")
    assert "err=" in r.headers["location"] and started == ["analyse"]
    post(client, "/e/acme/ai/approve-all")
    assert post(client, "/e/acme/ai/agent/run", phase="draft").status_code == 303
    assert started == ["analyse", "draft"]

    r = post(client, "/e/acme/ai/agent/message", message=f"look at {REAL_BUCKET}")
    assert "err=" in r.headers["location"] and "real" in r.headers["location"]
    assert (
        post(client, "/e/acme/ai/agent/message", message="S3-BUCKET-1 is fine").status_code == 303
    )
    assert started[-1] == "message"


def test_agent_job_runs_and_can_be_stopped_from_the_page(
    client: TestClient, eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real job with a fake session: rendered guardrails, status, Stop, one job at a time."""
    from awsccr.agents import claude_session as cs
    from awsccr.web import state as state_mod

    monkeypatch.setattr(cs, "auth_status", lambda fresh=False: {
        "installed": True, "logged_in": True, "plan": "", "method": ""})  # fmt: skip
    eng.save_meta(allowed_cloud_backends=["claude-code"])

    class FakeSession:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.stopped = False

        def stop(self) -> None:
            self.stopped = True

        def run(self) -> cs.SessionResult:
            for _ in range(400):
                if self.stopped:
                    return cs.SessionResult(status="stopped", message="Stopped by you.")
                time.sleep(0.01)
            return cs.SessionResult(status="done", reply="Finished.")

    monkeypatch.setattr(cs, "ClaudeSession", FakeSession)
    assert post(client, "/e/acme/ai/agent/run", phase="analyse").status_code == 303
    job = client.app.state.ccr.ai_jobs["acme"]  # type: ignore[attr-defined]
    for _ in range(200):
        if job.cancel is not None:
            break
        time.sleep(0.01)
    assert job.cancel is not None
    assert (eng.root / ".claude" / "settings.json").is_file()  # guardrails rendered first
    r = post(client, "/e/acme/ai/agent/run", phase="analyse")
    assert "already" in r.headers["location"]  # one job per engagement
    assert post(client, "/e/acme/ai/agent/stop").status_code == 303
    for _ in range(300):
        if job.status != "running":
            break
        time.sleep(0.01)
    assert job.status == "stopped" and "Stopped by you." in job.events
    assert job.cancel is None
    assert state_mod.Job.cancel is None


def test_page_says_when_triage_decisions_are_waiting(
    client: TestClient, eng: engagement.Engagement
) -> None:
    prompt = "triage decision(s) are waiting for you"
    assert prompt not in client.get("/e/acme/ai").text
    write_triage(eng)
    page = client.get("/e/acme/ai").text
    assert prompt in page and 'href="#triage">Review them' in page
    assert post(client, "/e/acme/ai/approve-all").status_code == 303
    remaining = [p.stem for p in (eng.path("work") / "triage").glob("*.json")]
    for check_id in remaining:
        post(client, "/e/acme/ai/approve", check_id=check_id, status="approved")
    assert prompt not in client.get("/e/acme/ai").text


def test_page_open_during_a_job_is_marked_to_refresh(
    client: TestClient, eng: engagement.Engagement
) -> None:
    """The page is rendered before the job's output exists, so it must reload when it ends."""
    jobs = client.app.state.ccr.ai_jobs  # type: ignore[attr-defined]
    jobs["acme"] = Job(status="running")
    page = client.get("/e/acme/ai").text
    assert 'data-state="running" data-refresh-on-finish' in page
    assert "this page refreshes itself" in page and "No triage yet" not in page

    write_triage(eng)
    assert "are waiting for you" not in client.get("/e/acme/ai").text  # not until it has ended
    jobs["acme"].status = "done"
    page = client.get("/e/acme/ai").text
    assert 'data-state="done" data-refresh-on-finish' in page
    assert "are waiting for you" in page


# --------------------------------------------------------------------- one review per scan (D-100)


def add_scan(
    eng: engagement.Engagement,
    name: str,
    checks: tuple[str, ...],
    rerun: dict[str, Any] | None = None,
) -> None:
    """A new masked run with these checks, all vulnerable."""
    run = eng.path("masked") / name
    rows = []
    for cid in checks:
        out = f"{cid.lower()}/check"
        (run / out).mkdir(parents=True)
        doc = check_doc(cid, ["S3-BUCKET-1"], [])
        (run / out / "all_resources.json").write_text(json.dumps(doc))
        rows.append({"check_id": cid, "check_title": f"{cid} title", "service": cid[:3],
                     "severity": "Medium", "status": "VULNERABLE", "output_path": out})  # fmt: skip
    meta = {"rerun": rerun} if rerun else {}
    (run / "summary.json").write_text(json.dumps({"run": meta, "checks": rows}))


def reviewed(client: TestClient, eng: engagement.Engagement) -> None:
    """A review with a decision, a finding, QA and an agent session on the first scan."""
    write_finding(eng)
    client.get("/e/acme/ai")
    post(client, "/e/acme/ai/approve-all")
    work = eng.path("work")
    (work / "qa.json").write_text(json.dumps({"items": [
        {"check_id": "S3-03", "verdict": "pass", "issues": []}]}))  # fmt: skip
    (work / "agent_reply.md").write_text("Old scan summary from the agent.")
    (eng.path("runs") / "agent_session.json").write_text(json.dumps({"session_id": "old"}))


def test_new_scan_starts_a_clean_review_and_keeps_the_old_one(
    client: TestClient, eng: engagement.Engagement
) -> None:
    reviewed(client, eng)
    add_scan(eng, "20990101T000000Z", ("IAM-07",))
    page = client.get("/e/acme/ai").text
    assert "Old scan summary" not in page and "No findings drafted yet" in page
    assert "No triage yet" in page and "1 earlier review(s)" in page
    assert "Not triaged yet" in page and "IAM-07" in page
    work, report = eng.path("work"), eng.path("report")
    assert not list((work / "triage").glob("*")) and not list((report / "findings").glob("*"))
    assert not (work / "approvals.json").exists() and not (work / "qa.json").exists()
    assert not (eng.path("runs") / "agent_session.json").exists()
    old = eng.path("runs") / "reviews" / "20260101T000000Z"
    assert (old / "work" / "triage" / "S3-03.json").is_file()
    assert (old / "work" / "approvals.json").is_file()
    assert (old / "report" / "findings" / "S3-03.json").is_file()
    assert json.loads((old / "review.json").read_text())["findings"] == 1
    assert post(client, "/e/acme/ai/approve-all").status_code == 303  # no error on empty
    assert validate_work(eng) == []
    assert client.get("/e/acme/ai").status_code == 200  # the second load moves nothing
    assert len(list((eng.path("runs") / "reviews").iterdir())) == 1


def test_rerun_keeps_the_review_but_forgets_the_rerun_checks(
    client: TestClient, eng: engagement.Engagement
) -> None:
    reviewed(client, eng)
    folder = eng.path("work") / "triage"
    (folder / "IAM-07.json").write_text(json.dumps(triage(
        check_id="IAM-07", rating_condition=None, potential_impact="Medium",
        evidence_refs=["IAM-PASSWORD-POLICY-1"])))  # fmt: skip
    post(client, "/e/acme/ai/approve", check_id="IAM-07", status="approved")
    add_scan(
        eng, "20990101T000000Z", ("S3-03", "IAM-07"),
        rerun={"of": "20260101T000000Z", "checks": ["IAM-07"]},
    )  # fmt: skip
    client.get("/e/acme/ai")
    assert (folder / "S3-03.json").is_file() and not (folder / "IAM-07.json").exists()
    assert set(json.loads((eng.path("work") / "approvals.json").read_text())) == {"S3-03"}
    assert (eng.path("report") / "findings" / "S3-03.json").is_file()
    assert (eng.path("work") / "agent_reply.md").is_file()
    assert not (eng.path("runs") / "reviews").exists()
    assert workfiles.load_review(eng)["scan"] == "20990101T000000Z"  # type: ignore[index]


def test_an_approval_does_not_cover_a_rewritten_triage(
    client: TestClient, eng: engagement.Engagement
) -> None:
    """Agents write triage files directly, so the old approval must not carry over."""
    from awsccr.agents import claude_session as cs

    client.get("/e/acme/ai")
    write_triage(eng)
    post(client, "/e/acme/ai/approve-all")
    assert "S3-03" in load_approvals(eng) and not cs.pending_approvals(eng)
    (eng.path("work") / "triage" / "S3-03.json").write_text(
        json.dumps(triage(justification="A different decision from the new scan."))
    )
    assert load_approvals(eng) == {} and cs.pending_approvals(eng) == ["S3-03"]
    assert "still need your approval" in str(cs.phase_problem(eng, "draft"))
    page = client.get("/e/acme/ai").text
    assert "triage changed after your last decision" in page and "1 waiting for you" in page


def test_work_from_before_reviews_keeps_only_what_is_current(
    client: TestClient, eng: engagement.Engagement
) -> None:
    """An engagement already mixing scans, as the real ones do: only safe work stays."""
    work, findings = eng.path("work"), eng.path("report") / "findings"
    (work / "triage").mkdir(exist_ok=True)
    findings.mkdir(exist_ok=True)
    scan = eng.path("masked") / "20260101T000000Z"
    scan_at = 1767225600  # 2026-01-01T00:00:00Z
    fresh = scan_at + 100

    def at(path: Path, moment: int) -> None:
        os.utime(path, (moment, moment))

    assert scan.is_dir()
    for name, moment in (("S3-03", fresh), ("GONE-01", fresh)):
        (work / "triage" / f"{name}.json").write_text(json.dumps(triage()))
        at(work / "triage" / f"{name}.json", moment)
    (work / "triage" / "IAM-07.json").write_text(json.dumps(triage(check_id="IAM-07")))
    at(work / "triage" / "IAM-07.json", scan_at - 100)
    (findings / "S3-03.json").write_text(json.dumps(finding()))
    at(findings / "S3-03.json", fresh)
    (findings / "IAM-07.json").write_text(json.dumps(finding(check_id="IAM-07")))
    at(findings / "IAM-07.json", scan_at - 100)
    (work / "approvals.json").write_text(json.dumps({
        "S3-03": {"status": "approved"}, "IAM-07": {"status": "approved"}}))  # fmt: skip
    at(work / "approvals.json", scan_at - 50)  # given before the current S3-03 triage
    (work / "qa.json").write_text(json.dumps({"items": [
        {"check_id": "S3-03", "verdict": "pass", "issues": []},
        {"check_id": "IAM-07", "verdict": "pass", "issues": []}]}))  # fmt: skip
    at(work / "qa.json", fresh)
    (work / "agent_reply.md").write_text("mixed")

    page = client.get("/e/acme/ai").text
    assert sorted(p.stem for p in (work / "triage").glob("*")) == ["S3-03"]
    assert sorted(p.stem for p in findings.glob("*")) == ["S3-03"]
    assert not (work / "approvals.json").exists() and not (work / "agent_reply.md").exists()
    assert [i["check_id"] for i in json.loads((work / "qa.json").read_text())["items"]] == ["S3-03"]
    assert "1 waiting for you" in page and "mixed work from before reviews" in page
    old = eng.path("runs") / "reviews" / "before-20260101T000000Z"
    assert (old / "work" / "approvals.json").is_file()
    assert (old / "work" / "triage" / "GONE-01.json").is_file()
    assert (old / "report" / "findings" / "IAM-07.json").is_file()


def test_earlier_evidence_and_exports_are_not_this_reviews(
    client: TestClient, eng: engagement.Engagement
) -> None:
    from awsccr import evidence

    reviewed(client, eng)
    captured = eng.path("runs") / evidence.EVIDENCE_DIR / "20260102T000000Z"
    captured.mkdir(parents=True)
    (captured / "evidence.json").write_text(json.dumps({"steps": []}))
    (eng.path("exports") / "findings_20260102T000000Z.md").write_text("old report")
    assert evidence.latest(eng)[0] == captured
    add_scan(eng, "20990101T000000Z", ("S3-03",))
    workfiles.sync_review(eng)
    (eng.path("runs") / "review.json").write_text(
        json.dumps({"scan": "20990101T000000Z", "started_at": "20990101T000000Z"})
    )
    assert evidence.latest(eng) == (None, {})
    page = client.get("/e/acme/ai").text
    assert "findings_20260102T000000Z" not in page
    assert "1 earlier export file(s)" in page
    assert "findings_20260102T000000Z" in client.get("/e/acme/downloads").text
    assert "old report" in client.get(
        "/e/acme/ai?preview=findings_20260102T000000Z.md"
    ).text  # fmt: skip


def test_draft_progress_counts_only_the_findings_it_owes(
    client: TestClient, eng: engagement.Engagement
) -> None:
    """The 13/33 report: approved false positives and earlier scans must not inflate the total."""
    from awsccr.agents import claude_session as cs

    folder = eng.path("work") / "triage"
    write_triage(eng)
    (folder / "IAM-07.json").write_text(json.dumps(triage(
        check_id="IAM-07", decision="false_positive", rating_condition=None,
        potential_impact="Medium", evidence_refs=["IAM-PASSWORD-POLICY-1"])))  # fmt: skip
    post(client, "/e/acme/ai/approve", check_id="S3-03", status="approved")
    post(client, "/e/acme/ai/approve", check_id="IAM-07", status="approved")
    assert cs.expected_outputs(eng, "draft") == ["report/findings/S3-03.json"]
    assert cs.expected_outputs(eng, "analyse") == [
        "work/triage/IAM-07.json", "work/triage/S3-03.json",
    ]  # fmt: skip
    assert cs.expected_outputs(eng, "continue") == []


def test_agent_job_says_what_was_not_written(
    client: TestClient, eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    from awsccr.agents import claude_session as cs

    monkeypatch.setattr(cs, "auth_status", lambda fresh=False: {
        "installed": True, "logged_in": True, "plan": "", "method": ""})  # fmt: skip
    eng.save_meta(allowed_cloud_backends=["claude-code"])

    class FakeSession:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def stop(self) -> None:
            pass

        def run(self) -> cs.SessionResult:
            write_triage(eng)
            return cs.SessionResult(status="done", written={"work/triage/S3-03.json"})

    monkeypatch.setattr(cs, "ClaudeSession", FakeSession)
    r = post(client, "/e/acme/ai/step", step="triage", backend="claude-code")
    assert r.headers["location"] == "/e/acme/ai#job"
    job = client.app.state.ccr.ai_jobs["acme"]  # type: ignore[attr-defined]
    for _ in range(300):
        if job.status != "running":
            break
        time.sleep(0.01)
    assert job.status == "done" and (job.done, job.total) == (1, 2)
    assert job.missing == ["IAM-07"] and job.scan == "20260101T000000Z"
    page = client.get("/e/acme/ai").text
    assert "1 of 2 written." in page and "Expected but not written" in page
    assert "Analyse and triage on Claude Code" in page


def test_finished_job_from_an_earlier_scan_is_not_shown(
    client: TestClient, eng: engagement.Engagement
) -> None:
    jobs = client.app.state.ccr.ai_jobs  # type: ignore[attr-defined]
    client.get("/e/acme/ai")
    jobs["acme"] = Job(status="done", label="Old draft", scan="20260101T000000Z")
    assert "Old draft" in client.get("/e/acme/ai").text
    add_scan(eng, "20990101T000000Z", ("S3-03",))
    assert "Old draft" not in client.get("/e/acme/ai").text


def test_dismiss_clears_a_finished_job_only(client: TestClient) -> None:
    jobs = client.app.state.ccr.ai_jobs  # type: ignore[attr-defined]
    jobs["acme"] = Job(status="running", label="Busy job")
    post(client, "/e/acme/ai/job/dismiss")
    assert "acme" in jobs
    jobs["acme"].status = "done"
    post(client, "/e/acme/ai/job/dismiss")
    assert "acme" not in jobs


def test_a_running_job_keeps_its_files_when_a_scan_lands(
    client: TestClient, eng: engagement.Engagement
) -> None:
    jobs = client.app.state.ccr.ai_jobs  # type: ignore[attr-defined]
    write_triage(eng)
    client.get("/e/acme/ai")
    jobs["acme"] = Job(status="running")
    add_scan(eng, "20990101T000000Z", ("IAM-07",))
    page = client.get("/e/acme/ai").text
    assert "A newer scan has finished" in page
    assert (eng.path("work") / "triage" / "S3-03.json").is_file()
    jobs["acme"].status = "done"
    client.get("/e/acme/ai")
    assert not (eng.path("work") / "triage" / "S3-03.json").exists()


def test_ai_jobs_and_scans_do_not_overlap(client: TestClient) -> None:
    state = client.app.state.ccr  # type: ignore[attr-defined]
    state.jobs["acme"] = Job(status="running")
    r = post(client, "/e/acme/ai/step", step="triage", backend="ollama")
    assert "scan" in r.headers["location"].lower() and "err=" in r.headers["location"]
    assert "A scan is running" in client.get("/e/acme/ai").text
    r = post(client, "/e/acme/ai/run", stage="triage", backend="ollama")
    assert "err=" in r.headers["location"]


def test_step_routes_keep_the_gates(client: TestClient, eng: engagement.Engagement) -> None:
    assert post(client, "/e/acme/ai/step", step="other", backend="ollama").status_code == 400
    r = post(client, "/e/acme/ai/step", step="triage", backend="openai")
    assert "err=" in r.headers["location"] and "allowed" in r.headers["location"]
    write_triage(eng)
    r = post(client, "/e/acme/ai/step", step="draft", backend="ollama")
    assert "err=" in r.headers["location"]  # decisions are still pending


def test_structured_draft_then_runs_qa(
    client: TestClient, eng: engagement.Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    from awsccr.web import state as state_mod

    write_triage(eng)
    post(client, "/e/acme/ai/approve-all")
    seen: list[str] = []

    def fake(_eng: Any, stage: str, *_a: Any, **_k: Any) -> list[Any]:
        seen.append(stage)
        return []

    monkeypatch.setattr("awsccr.agents.runner.run_stage", fake)
    assert post(client, "/e/acme/ai/step", step="draft", backend="ollama").status_code == 303
    job = client.app.state.ccr.ai_jobs["acme"]  # type: ignore[attr-defined]
    for _ in range(300):
        if job.status != "running":
            break
        time.sleep(0.01)
    assert seen == ["write", "qa"], job.events
    assert isinstance(job, state_mod.Job) and "Draft findings and QA" in job.label


def test_next_step_follows_the_review(client: TestClient, eng: engagement.Engagement) -> None:
    assert "Next: triage" in client.get("/e/acme/ai").text
    write_triage(eng)
    (eng.path("work") / "triage" / "IAM-07.json").write_text(json.dumps(triage(
        check_id="IAM-07", rating_condition=None, potential_impact="Medium",
        evidence_refs=["IAM-PASSWORD-POLICY-1"])))  # fmt: skip
    assert "are waiting for you" in client.get("/e/acme/ai").text
    post(client, "/e/acme/ai/approve-all")
    assert "Next: draft" in client.get("/e/acme/ai").text


def test_validation_problems_are_grouped() -> None:
    from awsccr.web.ai import group_problems

    groups = group_problems(["a.json: same", "b.json: same", "c.json: other", "no location"])
    assert groups[0] == {"what": "same", "where": ["a.json", "b.json"]}
    assert {"what": "no location", "where": []} in groups


# --------------------------------------------------------------------- logs and override (D-102)


def write_log(eng: engagement.Engagement, text: str) -> None:
    folder = eng.path("work") / "transcripts"
    folder.mkdir(exist_ok=True)
    (folder / "agent-draft-1.jsonl").write_text('{"a": "clean"}\n' + text + "\n")


def test_log_hit_warns_without_blocking_and_hides_the_word_by_default(
    client: TestClient, eng: engagement.Engagement
) -> None:
    write_log(eng, f'{{"a": "saw {REAL_BUCKET} here"}}')
    assert validate_work(eng) == []
    page = client.get("/e/acme/ai").text
    assert 'id="log-warnings"' in page and "S3-BUCKET-1" in page and "line 2" in page
    assert REAL_BUCKET not in page and "Mark as common word" not in page
    real = client.get("/e/acme/ai?real=1").text
    assert REAL_BUCKET in real and "Mark as common word" in real
    # Elsewhere in work/ it still blocks.
    (eng.path("work") / "notes.md").write_text(REAL_BUCKET)
    assert validate_work(eng)


def test_common_word_stops_flagging_stays_masked_and_can_be_undone(
    client: TestClient, eng: engagement.Engagement
) -> None:
    write_log(eng, f'{{"a": "{REAL_BUCKET}"}}')
    (eng.path("work") / "notes.md").write_text(REAL_BUCKET)
    assert validate_work(eng)
    r = post(client, "/e/acme/ai/common-word", token="S3-BUCKET-1")
    assert r.status_code == 303 and "err=" not in r.headers["location"]
    tokens = TokenMap.load(eng.path("vault") / "token_map.json")
    assert tokens.common == {"S3-BUCKET-1"} and tokens.forward[REAL_BUCKET] == "S3-BUCKET-1"
    assert validate_work(eng) == []
    assert Masker(tokens).text(REAL_BUCKET) == "S3-BUCKET-1"  # still masked
    log = (eng.path("runs") / "command_log.jsonl").read_text()
    assert "mark-common-word" in log and REAL_BUCKET not in log
    assert "Marked as common words" in client.get("/e/acme/ai").text
    post(client, "/e/acme/ai/common-word", token="S3-BUCKET-1", common="0")
    assert validate_work(eng)
    assert "unmark-common-word" in (eng.path("runs") / "command_log.jsonl").read_text()


def test_identifiers_and_unknown_tokens_cannot_be_common_words(
    client: TestClient, eng: engagement.Engagement
) -> None:
    path = eng.path("vault") / "token_map.json"
    tokens = TokenMap.load(path)
    account = tokens.token("123456789012", "account")
    tokens.save(path)
    r = post(client, "/e/acme/ai/common-word", token=account)
    assert "err=" in r.headers["location"]
    assert "err=" in post(client, "/e/acme/ai/common-word", token="NOPE-1").headers["location"]
    assert TokenMap.load(path).common == set()
    client.app.state.ccr.ai_jobs["acme"] = Job(status="running")  # type: ignore[attr-defined]
    assert "err=" in post(client, "/e/acme/ai/common-word", token="S3-BUCKET-1").headers["location"]


def test_identifier_patterns_in_logs_are_listed_without_a_button(
    client: TestClient, eng: engagement.Engagement
) -> None:
    write_log(eng, '{"a": "account 123456789012"}')
    real = client.get("/e/acme/ai?real=1").text
    assert "account ID left unmasked" in real and "123456789012" not in real
    assert validate_work(eng) == []


def test_export_anyway_needs_a_reason_and_is_recorded(
    client: TestClient, eng: engagement.Engagement
) -> None:
    write_finding(eng)  # no approval, so validation fails
    problems = validate_work(eng)
    assert problems
    page = client.get("/e/acme/ai").text
    assert "Export anyway" in page and "/ai/export-anyway" in page
    r = post(client, "/e/acme/ai/export-anyway", reason="   ")
    assert "xerr=" in r.headers["location"] and not list(eng.path("exports").iterdir())
    assert "validation" in post(client, "/e/acme/ai/export").headers["location"]
    r = post(client, "/e/acme/ai/export-anyway", reason="Client accepted this one")
    assert "overridden" in r.headers["location"]
    assert any(p.suffix == ".md" for p in eng.path("exports").iterdir())
    lines = (eng.path("runs") / "command_log.jsonl").read_text().splitlines()
    entries = [json.loads(line) for line in lines]
    entry = next(e for e in entries if "export-anyway" in e["command"] and "ai" in e["command"])
    assert "Client accepted this one" in json.dumps(entry)
    assert problems[0] in json.dumps(entry)


def test_export_anyway_still_needs_findings(client: TestClient) -> None:
    r = post(client, "/e/acme/ai/export-anyway", reason="nothing to export")
    assert "xerr=" in r.headers["location"]
