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
