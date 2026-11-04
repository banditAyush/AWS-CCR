"""Download everything zip and readable run labels (D-094)."""

from __future__ import annotations

import csv
import io
import json
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.core.catalog import default_catalog
from awsccr.core.session import AccountSession
from awsccr.reporting import runlabel
from awsccr.reporting.bundle import attack_chain_rows, bundle_name, write_bundle
from tests.web.test_app import new_engagement, post
from tests.web.test_features import ACCT, client, eng_of, synthetic_run

__all__ = ["client"]  # pytest fixture re-export

RUN = "20261103T105540Z"

PATHS = {
    "resources": [
        {
            "id": "AP-1",
            "severity": "Critical",
            "title": "Public instance with admin role",
            "steps": [
                {"stage": "entry", "resource_type": "instance", "resource_name": "web",
                 "resource_id": "i-1", "account_id": ACCT, "region": "us-east-1",
                 "check_id": "EC2-04", "evidence": "public IP"},
                {"stage": "privilege", "resource_type": "iam-role", "resource_name": "admin",
                 "resource_id": "AROAEXAMPLE", "account_id": ACCT, "region": "global",
                 "check_id": "", "evidence": "AdministratorAccess"},
            ],
        }
    ]
}  # fmt: skip


@pytest.fixture
def ist(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def with_run(client: TestClient, tmp_path: Path, session: AccountSession) -> tuple[str, Path]:
    slug = new_engagement(client)
    eng = eng_of(tmp_path, slug)
    run = synthetic_run(eng, session, mute=False, timestamp=RUN)
    (run / "attack_paths.json").write_text(json.dumps(PATHS))
    return slug, run


def members(zf: zipfile.ZipFile) -> dict[str, str]:
    """Archive names without the top folder."""
    return {n.split("/", 1)[1]: n for n in zf.namelist()}


def test_labels_and_stamp_use_local_zone(ist: None) -> None:
    assert runlabel.when(RUN) == "Tue 3 Nov 2026, 16:25 IST"
    assert (
        runlabel.run_label(RUN, ["20261101T000000Z", RUN]) == "Scan 2 · Tue 3 Nov 2026, 16:25 IST"
    )
    assert runlabel.stamp(RUN) == "2026-11-03_1625IST"
    assert runlabel.run_label("not-a-stamp") == "not-a-stamp"
    assert runlabel.stamp("not-a-stamp") == "not-a-stamp"


def test_bundle_contents_and_name(
    client: TestClient, tmp_path: Path, session: AccountSession, ist: None
) -> None:
    slug, run = with_run(client, tmp_path, session)
    eng = eng_of(tmp_path, slug)
    assert bundle_name(eng, run) == f"Acme-Corp_{ACCT}_2026-11-03_1625IST_deliverables.zip"

    r = post(client, f"/e/{slug}/bundle")
    assert r.status_code == 303
    assert r.headers["location"].endswith(f"exports/{bundle_name(eng, run)}")
    download = client.get(r.headers["location"])
    assert download.status_code == 200

    with zipfile.ZipFile(io.BytesIO(download.content)) as zf:
        m = members(zf)
        for name in (
            "README.txt", "logs/api_calls.json", "lists/inventory.csv",
            "lists/summary.csv", "lists/internet_exposed_resources.csv",
            "lists/attack_chain_resources.csv", f"reports/executive_report_{RUN}.html",
        ):  # fmt: skip
            assert name in m, name
        assert any(n.startswith("reports/") and n.endswith(".xlsx") for n in m)
        assert any(n.startswith("scan/") for n in m)
        chain = list(
            csv.DictReader(io.StringIO(zf.read(m["lists/attack_chain_resources.csv"]).decode()))
        )
        assert [(c["path_id"], c["step_no"], c["stage"]) for c in chain] == [
            ("AP-1", "1", "entry"),
            ("AP-1", "2", "privilege"),
        ]
        exposed = zf.read(m["lists/internet_exposed_resources.csv"]).decode()
        assert "web-public" in exposed
        readme = zf.read(m["README.txt"]).decode()
        assert "16:25 IST" in readme and ACCT in readme and "REAL IDENTIFIERS" in readme

    downloads = client.get(f"/e/{slug}/downloads").text
    assert "Download everything" in downloads and bundle_name(eng, run) in downloads
    assert "Scan 1 · Tue 3 Nov 2026, 16:25 IST" in downloads


def test_bundle_for_old_run_notes_what_is_missing(
    client: TestClient, tmp_path: Path, session: AccountSession
) -> None:
    slug, run = with_run(client, tmp_path, session)
    for name in ("attack_paths.json", "attack_paths.csv", "exposure.csv", "scan.log"):
        (run / name).unlink(missing_ok=True)
    eng = eng_of(tmp_path, slug)
    assert attack_chain_rows(run) is None

    result = write_bundle(eng, run, default_catalog())
    with zipfile.ZipFile(result.path) as zf:
        m = members(zf)
        assert "lists/attack_chain_resources.csv" not in m
        readme = zf.read(m["README.txt"]).decode()
    assert "Not included:" in readme
    assert "attack chain resources: this scan has no attack path data" in readme
    assert "internet exposure list: not present" in readme


def test_bundle_name_for_org_and_unsafe_client(tmp_path: Path) -> None:
    root = tmp_path / "eng"
    eng = engagement.create(root, client="Acme / Corp*")
    run = root / "runs" / "x" / RUN
    run.mkdir(parents=True)
    accounts = [{"account_id": a} for a in (ACCT, "9" * 12)]  # second fake ID built at runtime
    (run / "summary.json").write_text(json.dumps({"run": {"accounts": accounts}}))
    name = bundle_name(eng, run)
    assert "_org-2accts_" in name and name.endswith("_deliverables.zip")
    assert "/" not in name and "*" not in name and " " not in name


def test_bundle_needs_csrf_and_a_run(client: TestClient) -> None:
    slug = new_engagement(client)
    assert client.post(f"/e/{slug}/bundle", data={}).status_code == 403
    assert post(client, f"/e/{slug}/bundle").status_code == 400


def test_bundle_for_a_chosen_older_scan(
    client: TestClient, tmp_path: Path, session: AccountSession, ist: None
) -> None:
    slug, old = with_run(client, tmp_path, session)
    eng = eng_of(tmp_path, slug)
    new = synthetic_run(eng, session, mute=False, timestamp="20261104T080000Z")
    (eng.path("exports") / "findings_20261104T090000Z.md").write_text("# findings\n")

    r = post(client, f"/e/{slug}/bundle", run=old.name)
    assert r.status_code == 303 and r.headers["location"].endswith(bundle_name(eng, old))
    assert bundle_name(eng, old) != bundle_name(eng, new)  # each scan gets its own name
    with zipfile.ZipFile(eng.path("exports") / bundle_name(eng, old)) as zf:
        m = members(zf)
        assert f"reports/executive_report_{old.name}.html" in m
        assert not any(n.startswith("reports/findings_") for n in m)
        readme = zf.read(m["README.txt"]).decode()
        assert old.name in readme and "AI final report: left out" in readme

    assert post(client, f"/e/{slug}/bundle").headers["location"].endswith(bundle_name(eng, new))
    with zipfile.ZipFile(eng.path("exports") / bundle_name(eng, new)) as zf:
        assert "reports/findings_20261104T090000Z.md" in members(zf)

    assert post(client, f"/e/{slug}/bundle", run="20990101T000000Z").status_code == 404
    page = client.get(f"/e/{slug}/downloads").text
    assert (
        f'<option value="{new.name}" selected>' in page and f'<option value="{old.name}" >' in page
    )
