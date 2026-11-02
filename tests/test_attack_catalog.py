"""Attack catalog schema guard (D-088): keeps data/attack_catalog.yaml honest as it grows."""

from __future__ import annotations

import re
from typing import Any

import pytest

from awsccr.core.catalog import default_catalog
from awsccr.shared.attack_paths import RULES
from awsccr.shared.attack_signals import SIGNALS
from awsccr.shared.iam_analysis import ACTION_RULES, ATTACK_RULES, PRIVESC_RULES
from scripts import attack_coverage

ID_RE = re.compile(r"^ATK-(IA|EX|PS|PE|DE|CA|DI|LM|CO|EF|IM|CH)-\d{3}$")
STATES = set(attack_coverage.STATES)
REQUIRED = ("id", "name", "kind", "tactic", "summary", "coverage", "sources")
DATA_READ = {"s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter",
             "ssm:GetParameters", "dynamodb:GetItem", "ec2:GetPasswordData"}  # fmt: skip


@pytest.fixture(scope="module")
def doc() -> dict[str, Any]:
    return attack_coverage.load()


def test_ids_unique_and_well_formed(doc: dict[str, Any]) -> None:
    ids = [e["id"] for e in doc["techniques"]]
    assert len(ids) == len(set(ids))
    assert all(ID_RE.match(i) for i in ids), [i for i in ids if not ID_RE.match(i)]
    assert len({e["name"] for e in doc["techniques"]}) == len(ids)


def test_required_fields_and_states(doc: dict[str, Any]) -> None:
    for e in doc["techniques"]:
        assert all(e.get(k) for k in REQUIRED), e["id"]
        assert e["kind"] in ("technique", "chain")
        assert e["tactic"] in attack_coverage.TACTICS
        assert e["coverage"]["state"] in STATES, e["id"]
        if e["coverage"]["state"] == "covered":
            assert e["coverage"]["refs"], f"{e['id']} is covered but names no check or rule"


def test_sources_resolve(doc: dict[str, Any]) -> None:
    keys = {s["key"] for s in doc["sources"]}
    assert all(s["url"].startswith("https://") for s in doc["sources"])
    for e in doc["techniques"]:
        for src in e["sources"]:
            key = src if isinstance(src, str) else src.get("key", "")
            assert key in keys or str(key).startswith("https://"), (e["id"], src)


def test_refs_point_at_real_checks_and_rules(doc: dict[str, Any]) -> None:
    checks = {c.check_id for c in default_catalog().all()}
    paths = {r.name for r in RULES}
    iam = {r.name for r in PRIVESC_RULES + ATTACK_RULES + ACTION_RULES}
    for e in doc["techniques"]:
        for ref in e["coverage"]["refs"]:
            if ref.startswith("ap:"):
                assert ref[3:] in paths, (e["id"], ref)
            elif ref.startswith("iam:"):
                assert ref[4:] in iam, (e["id"], ref)
            elif ref.startswith("sig:"):
                assert ref[4:] in SIGNALS, (e["id"], ref)
            else:
                assert ref in checks, (e["id"], ref)


def test_chain_steps_are_catalog_ids(doc: dict[str, Any]) -> None:
    ids = {e["id"] for e in doc["techniques"]}
    for e in doc["techniques"]:
        if e["kind"] == "chain":
            assert e["steps"] and all(s in ids for s in e["steps"]), e["id"]


def test_detection_never_needs_data_reads(doc: dict[str, Any]) -> None:
    """Detection uses configuration only; secret or data reads are never planned."""
    for e in doc["techniques"]:
        for d in e.get("data_needed") or []:
            assert d["api"] not in DATA_READ, (e["id"], d["api"])


def test_guardduty_names_are_verified(doc: dict[str, Any]) -> None:
    """GuardDuty finding types cited per entry must be confirmed from the AWS docs."""
    verified = set(doc.get("guardduty_finding_types_verified") or [])
    assert verified, "no verified GuardDuty finding types recorded"
    for e in doc["techniques"]:
        for name in e.get("guardduty") or []:
            assert name in verified, (e["id"], name)


def test_report_is_current() -> None:
    assert attack_coverage.main(["--check"]) == 0, "run python scripts/attack_coverage.py"
