"""Pentest checklist coverage map (D-093): every row is valid and every ref exists."""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.catalog import default_catalog
from awsccr.shared.attack_paths import RULES
from awsccr.shared.attack_signals import SIGNALS
from awsccr.shared.iam_analysis import ACTION_RULES, ATTACK_RULES, PRIVESC_RULES
from scripts import attack_coverage, checklist_coverage

FIELDS = ("no", "service", "test_case", "mitre", "status", "refs", "catalog_ids", "note")


@pytest.fixture(scope="module")
def rows() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = checklist_coverage.load()["rows"]
    return data


def known_refs() -> set[str]:
    checks = {e.check_id for e in default_catalog().all()}
    iam = {f"iam:{r.name}" for r in (*PRIVESC_RULES, *ATTACK_RULES, *ACTION_RULES)}
    paths = {f"ap:{r.name}" for r in RULES}
    sigs = {f"sig:{s}" for s in SIGNALS}
    return checks | iam | paths | sigs


def test_rows_unique_and_complete(rows: list[dict[str, Any]]) -> None:
    numbers = [r["no"] for r in rows]
    assert len(numbers) == len(set(numbers))
    for r in rows:
        assert set(FIELDS) <= set(r), r["no"]
        assert isinstance(r["no"], int) and r["test_case"] and r["service"] and r["note"]


def test_statuses(rows: list[dict[str, Any]]) -> None:
    for r in rows:
        assert r["status"] in checklist_coverage.STATUSES, r["no"]
        if r["status"] == "covered":
            assert r["refs"], r["no"]


def test_refs_exist(rows: list[dict[str, Any]]) -> None:
    known = known_refs()
    unknown = {(r["no"], ref) for r in rows for ref in r["refs"] if ref not in known}
    assert not unknown


def test_catalog_ids_exist(rows: list[dict[str, Any]]) -> None:
    ids = {e["id"] for e in attack_coverage.load()["techniques"]}
    unknown = {(r["no"], i) for r in rows for i in r["catalog_ids"] if i not in ids}
    assert not unknown


def test_report_is_current() -> None:
    assert checklist_coverage.main(["--check"]) == 0
