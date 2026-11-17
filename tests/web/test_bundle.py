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
from awsccr.reporting.bundle import (
    attack_chain_rows,
    bundle_name,
    scan_entry,
    short_check_folder,
    top_folder,
    write_bundle,
)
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


def test_longest_paths_fit_windows_limits(
    client: TestClient, tmp_path: Path, session: AccountSession
) -> None:
    """Full path after Windows "Extract All" stays within Excel's 218 and Windows' 260."""
    slug, run = with_run(client, tmp_path, session)
    eng = eng_of(tmp_path, slug)
    eng.meta["client"] = "A very long client name that goes on and on for far too long Pvt Ltd"
    longest = max(default_catalog().all(), key=lambda e: len(e.module_name))
    rel = f"{longest.service_slug}/{longest.module_name}/vulnerable_resources.json"
    rows = {f"{longest.service_slug}/{longest.module_name}": {"check_id": longest.check_id}}
    base = "C:\\Users\\firstname.lastname\\Downloads\\"  # 38 characters
    stem = bundle_name(eng, run).removesuffix(".zip")
    full = f"{base}{stem}\\{top_folder(run)}\\scan\\{scan_entry(rel, rows)}"
    assert len(stem) <= 65
    assert len(full) <= 180, full
    result = write_bundle(eng, run, default_catalog())
    with zipfile.ZipFile(result.path) as zf:
        longest_entry = max(zf.namelist(), key=len)
        assert len(f"{base}{stem}/{longest_entry}") <= 218, longest_entry


def test_check_folders_are_check_ids() -> None:
    entries = default_catalog().all()
    folders = [short_check_folder(e.module_name, e.check_id) for e in entries]
    assert folders == [e.check_id for e in entries]
    assert len(set(folders)) == len(folders)
    assert all(len(f) <= 13 for f in folders)
    long_a, long_b = "x" * 60 + "_a", "x" * 60 + "_b"
    assert short_check_folder(long_a) != short_check_folder(long_b)
    assert len(short_check_folder(long_a)) == 10
    assert short_check_folder("short_name") != "short_name"


def test_scan_index_maps_short_folders_to_output_paths(
    client: TestClient, tmp_path: Path, session: AccountSession
) -> None:
    slug, run = with_run(client, tmp_path, session)
    eng = eng_of(tmp_path, slug)
    disk_before = sorted(p for p in run.rglob("*") if p.is_file() and p.suffix == ".json")
    with zipfile.ZipFile(write_bundle(eng, run, default_catalog()).path) as zf:
        m = members(zf)
        rows = list(csv.DictReader(io.StringIO(zf.read(m["lists/scan_index.csv"]).decode())))
        assert rows
        for row in rows:
            assert (run / row["output_path"]).is_dir()  # on disk keeps full names
            assert f"{row['folder_in_zip']}/all_resources.json" in m
            assert row["folder_in_zip"].split("/")[2] == row["check_id"]
            original = (run / row["output_path"] / "all_resources.json").read_bytes()
            assert zf.read(m[f"{row['folder_in_zip']}/all_resources.json"]) == original
    assert disk_before == sorted(p for p in run.rglob("*") if p.is_file() and p.suffix == ".json")


def test_top_folder_differs_per_account_and_scan(tmp_path: Path) -> None:
    folders = set()
    for acct, ts in ((ACCT, RUN), ("9" * 12, RUN), (ACCT, "20261104T080000Z")):
        run = tmp_path / acct / ts
        run.mkdir(parents=True)
        (run / "summary.json").write_text(json.dumps({"run": {"accounts": [{"account_id": acct}]}}))
        folders.add(top_folder(run))
    assert len(folders) == 3
