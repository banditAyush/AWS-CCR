"""AI review page: models, approvals, findings preview and export (D-063)."""

from __future__ import annotations

import json
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.agents import runner
from awsccr.privacy.tokens import TokenMap
from awsccr.web.app import create_app
from tests.agents.test_runner import S3_CMD, Model
from tests.agents.test_runner import eng as eng  # fixture re-export
from tests.agents.test_validate import finding, triage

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
    card = page[page.index('id="final"') : page.index('id="ready"')]
    assert "validation problem(s)" in card and "see the problems" in card  # shown where it lands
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
