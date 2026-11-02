"""Web UI command log and persisted scan log (D-084)."""

from __future__ import annotations

import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from awsccr.core import auditlog
from tests.web.test_app import connect, new_engagement, post
from tests.web.test_features import client, eng_of, wait

__all__ = ["client"]  # pytest fixture re-export


def eventually(path: Path) -> Path:
    for _ in range(100):  # the job writes its log just after reporting "done"
        if path.exists():
            break
        time.sleep(0.05)
    return path


def test_scan_writes_logs(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    connect(client, slug)
    post(client, f"/e/{slug}/access/confirm")
    post(client, f"/e/{slug}/run", services="guardduty", regions=["us-east-1"])
    job = wait(client, slug)
    assert job.status == "done", job.events

    eng = eng_of(tmp_path, slug)
    run_dir = eng.runs()[-1]
    scan_log = eventually(run_dir / "scan.log").read_text()
    assert "Running" in scan_log and "Output written" in scan_log
    assert (run_dir / "api_calls.json").exists()

    log_path = eventually(eng.path("runs") / auditlog.LOG_NAME)
    for _ in range(100):
        entries = [json.loads(line) for line in log_path.read_text().splitlines()]
        if any(e["command"][:2] == ["web", "scan"] for e in entries):
            break
        time.sleep(0.05)
    posts = [e["command"][2] for e in entries if e["command"][:2] == ["web", "POST"]]
    assert f"/e/{slug}/access" in posts and f"/e/{slug}/run" in posts
    access = next(e for e in entries if e["command"] == ["web", "POST", f"/e/{slug}/access"])
    assert access["source"] == "web" and isinstance(access["exit_code"], int)
    scan = next(e for e in entries if e["command"][:2] == ["web", "scan"])
    assert scan["exit_code"] == 0 and scan["job_log"].endswith("scan.log")
    # Form values (credentials on the Access page) are never logged.
    assert "testing" not in log_path.read_text()
    assert not (eng.path("work") / auditlog.LOG_NAME).exists()
