"""Attack paths over multi-hop role chains (D-091): fixture-based runs, no AWS calls."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import boto3
import pytest

from awsccr.core.collector import CollectorCache
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import mask_run
from awsccr.reporting.output import write_run
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.shared import attack_paths as ap
from awsccr.shared import exposure
from tests.shared.test_attack_paths import (
    REGION,
    by_rule,
    ctx,
    gaps,
    make_run,
    outcome,
    res,
    with_iam,
)
from tests.shared.test_iam_analysis import ACCT, ADMIN_ARN, user
from tests.shared.test_role_graph import ROOT, arn, assume_on, trust, trusted

OTHER = "2109" + "87654321"


@pytest.fixture
def offline() -> AccountSession:
    return AccountSession(boto3.Session(region_name=REGION), name="test", home_region=REGION)


CHAIN_RULES = (
    "role_chain_to_admin",
    "cross_account_chain_to_admin",
    "workload_role_chain_to_admin",
)


def chain_roles(first: dict[str, Any], hop: str = "hop-role", admin: str = "vault-admin") -> list:
    return [
        trusted(hop, first, policies=(assume_on(),)),
        trusted(admin, trust({"AWS": ROOT}), admin=True),
    ]


def analyse(offline: AccountSession, run: Any = None, **kw: Any) -> Any:
    run = run or make_run()
    cache = CollectorCache()
    with_iam(cache, offline, run, **kw)
    ap.attack_paths(run, ctx(cache))
    return run


def test_rules_registered() -> None:
    rules = {r.name: r for r in ap.RULES}
    assert {n: rules[n].severity for n in CHAIN_RULES} == {
        "role_chain_to_admin": "Medium",
        "cross_account_chain_to_admin": "High",
        "workload_role_chain_to_admin": "High",
    }
    assert ap.rule_inputs(rules["workload_role_chain_to_admin"])[-1] == (
        "collector:ecs_task_definition"
    )


def test_role_chain_to_admin(offline: AccountSession) -> None:
    roles = chain_roles(trust({"AWS": [arn("user", "dev"), arn("user", "ops")]}))
    run = analyse(
        offline,
        users=[user("dev"), user("ops"), user("boss", managed=[ADMIN_ARN])],
        roles=roles,
    )
    paths = {p["resource_name"]: p for p in by_rule(run)["role_chain_to_admin"]}
    dev = paths["dev"]
    assert dev["severity"] == "Medium" and dev["resource_type"] == "iam-user"
    assert [s["stage"] for s in dev["steps"]] == ["entry", "privilege", "privilege", "target"]
    assert [s["resource_name"] for s in dev["steps"][1:3]] == ["hop-role", "vault-admin"]
    assert "exact trust" in dev["steps"][1]["evidence"]
    assert "identity policy allows sts:AssumeRole" in dev["steps"][2]["evidence"]
    assert "administrator access" in dev["steps"][2]["evidence"]
    assert "(dev -> hop-role -> vault-admin)" in dev["narrative"]
    # The middle role is itself a start (one hop); the admin role is never a start.
    assert paths["hop-role"]["resource_type"] == "iam-role"
    assert "vault-admin" not in paths


def test_role_chain_severity_raised_for_weak_user(offline: AccountSession) -> None:
    dev = arn("user", "dev")
    run = make_run(
        outcome(
            "IAM-08",
            res("iam-access-key", "dev/****ABCD", arn=dev, region=None, reason="Key is old."),
        )
    )
    analyse(offline, run, users=[user("dev")], roles=chain_roles(trust({"AWS": dev})))
    [path] = [p for p in by_rule(run)["role_chain_to_admin"] if p["resource_name"] == "dev"]
    assert path["severity"] == "High"
    assert path["steps"][1]["stage"] == "weakness" and path["steps"][1]["check_id"] == "IAM-08"
    assert "The user also has Key is old." in path["narrative"]
    assert "IAM-08" in path["related_check_ids"]


def test_no_chain_no_path(offline: AccountSession) -> None:
    run = analyse(offline, users=[user("dev")], roles=chain_roles(trust({"AWS": ROOT})))
    # dev has no sts:AssumeRole, so the root trust gives it no edge.
    paths = by_rule(run)
    assert all(p["resource_name"] != "dev" for p in paths.get("role_chain_to_admin", []))
    assert "cross_account_chain_to_admin" not in paths


def test_cross_account_chain(offline: AccountSession) -> None:
    other_root = f"arn:aws:iam::{OTHER}:root"
    roles = chain_roles(trust({"AWS": other_root}))
    # A direct (one-hop) external trust is left to iam_cross_account_privileged.
    roles.append(trusted("direct-admin", trust({"AWS": other_root}), admin=True))
    run = analyse(offline, roles=roles)
    [path] = by_rule(run)["cross_account_chain_to_admin"]
    assert path["severity"] == "High" and path["resource_type"] == "aws-account"
    assert path["resource_id"] == OTHER and path["account_id"] == ACCT
    assert path["narrative"].startswith(f"account {OTHER} can assume role hop-role")
    assert "vault-admin" in path["narrative"] and "direct-admin" not in path["narrative"]
    assert "caller's own policies unknown" in path["steps"][1]["evidence"]


def test_cross_account_chain_critical_for_anyone_and_federated(offline: AccountSession) -> None:
    run = analyse(offline, roles=chain_roles(trust("*")))
    [star] = by_rule(run)["cross_account_chain_to_admin"]
    assert star["severity"] == "Critical" and star["resource_type"] == "any-principal"
    assert star["narrative"].startswith("anyone (*) can assume role hop-role")

    org = {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}
    [org_star] = by_rule(analyse(offline, roles=chain_roles(trust("*", Condition=org))))[
        "cross_account_chain_to_admin"
    ]
    assert org_star["severity"] == "High"  # restricted by a condition (lead review, D-091)

    provider = f"arn:aws:iam::{ACCT}:oidc-provider/token.actions.githubusercontent.com"
    web = trust({"Federated": provider}, action="sts:AssumeRoleWithWebIdentity")
    [fed] = by_rule(analyse(offline, roles=chain_roles(web)))["cross_account_chain_to_admin"]
    assert fed["severity"] == "Critical" and fed["resource_type"] == "iam-federated-provider"

    cond = {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/*"}}
    scoped = trust({"Federated": provider}, action="sts:AssumeRoleWithWebIdentity", Condition=cond)
    [fed2] = by_rule(analyse(offline, roles=chain_roles(scoped)))["cross_account_chain_to_admin"]
    assert fed2["severity"] == "High"
    assert "conditional on token.actions.githubusercontent.com:sub" in fed2["steps"][1]["evidence"]


def lambda_run(offline: AccountSession, fns: dict[str, str]) -> tuple[Any, CollectorCache]:
    cache = CollectorCache()
    lam = cache.get(LambdaCollector, offline, REGION)
    lam.memo(
        "functions",
        lambda: [
            {
                "FunctionName": n,
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCT}:function:{n}",
                "Role": arn("role", r),
            }
            for n, r in fns.items()
        ],
    )
    for n in fns:
        lam.memo(
            ("urls", n),
            lambda: [
                {"FunctionUrl": "https://abc.lambda-url.us-east-1.on.aws/", "AuthType": "NONE"}
            ],
        )
    return make_run(), cache


def test_workload_role_chain(offline: AccountSession) -> None:
    run, cache = lambda_run(offline, {"orders-api": "fn-role", "admin-api": "vault-admin"})
    roles = chain_roles(trust({"Service": "lambda.amazonaws.com"}), hop="fn-role")
    with_iam(cache, offline, run, roles=roles)
    exposure.exposure_inventory(run, ctx(cache))
    ap.attack_paths(run, ctx(cache))
    paths = by_rule(run)
    [path] = paths["workload_role_chain_to_admin"]
    assert path["resource_name"] == "orders-api" and path["severity"] == "High"
    assert [s["resource_name"] for s in path["steps"]] == [
        "orders-api",
        "fn-role",
        "vault-admin",
        ACCT,
    ]
    assert "runs with role fn-role" in path["narrative"]
    assert "(fn-role -> vault-admin)" in path["narrative"]
    # The function whose role is directly admin is covered by the existing rules only.
    assert {p["resource_name"] for p in paths["lambda_url_privileged_role"]} == {"admin-api"}


def test_workload_without_chain(offline: AccountSession) -> None:
    run, cache = lambda_run(offline, {"orders-api": "fn-role"})
    with_iam(cache, offline, run, roles=[trusted("fn-role", trust({"Service": "x"}))])
    exposure.exposure_inventory(run, ctx(cache))
    ap.attack_paths(run, ctx(cache))
    assert "workload_role_chain_to_admin" not in by_rule(run)


def test_not_evaluated_without_iam(offline: AccountSession) -> None:
    run = make_run()
    ap.attack_paths(run, ctx(CollectorCache()))
    for rule in CHAIN_RULES:
        assert any(g["input"] == "iam" for g in gaps(run, rule)), rule
    assert not run.artifacts["attack_paths"]["resources"]


def test_chains_written_and_masked(offline: AccountSession, tmp_path: Path) -> None:
    run = make_run()
    roles = chain_roles(
        trust({"AWS": [arn("user", "wombat-dev"), f"arn:aws:iam::{OTHER}:root"]}),
        hop="platypus-hop",
        admin="echidna-admin",
    )
    analyse(offline, run, users=[user("wombat-dev")], roles=roles)
    rules = by_rule(run)
    assert rules["role_chain_to_admin"] and rules["cross_account_chain_to_admin"]
    run_dir = write_run(run, tmp_path / "out", timestamp="20260101T000000Z")
    iam_doc = json.loads((run_dir / "iam_analysis.json").read_text())
    assert any(
        c["path_text"] == "wombat-dev -> platypus-hop -> echidna-admin"
        for c in iam_doc["role_chains"]
    )

    result = mask_run(run_dir, tmp_path / "masked", tmp_path / "vault" / "map.json")
    assert result.problems == []
    for name in ("attack_paths.json", "attack_paths.csv", "iam_analysis.json"):
        text = (result.masked_dir / name).read_text()
        for real in ("wombat-dev", "platypus-hop", "echidna-admin", ACCT, OTHER):
            assert real not in text, (name, real)
    masked = json.loads((result.masked_dir / "iam_analysis.json").read_text())
    assert masked["role_chains"] and " -> " in masked["role_chains"][0]["path_text"]
