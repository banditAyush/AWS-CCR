"""IAM privilege-escalation and least-privilege analysis (D-081)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import boto3
import pytest

from awsccr.core.aws_helpers import RECORDER, AccessDenied
from awsccr.core.catalog import default_catalog
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.postprocess import STEP_MODULES, PostContext, PostOptions, load_steps
from awsccr.core.registry import RegisteredCheck, discover
from awsccr.core.runner import AccountTarget, RunInfo, RunResult, execute
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import collect, mask_run
from awsccr.reporting.output import write_run
from awsccr.services.iam.collector import IamCollector
from awsccr.shared import iam_analysis as ia
from awsccr.shared.iam_policy import AuthorizationDetails
from tests.conftest import FAKE_ACCOUNT

REGION = "us-east-1"
ACCT = FAKE_ACCOUNT
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def doc(*stmts: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(stmts)}


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def inline(name: str, *stmts: dict[str, Any]) -> dict[str, Any]:
    return {"PolicyName": name, "PolicyDocument": doc(*stmts)}


def user(
    name: str,
    *policies: dict[str, Any],
    groups: list[str] | None = None,
    managed: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "UserName": name,
        "UserId": f"AIDA{name.upper():0<16}"[:20],
        "Arn": f"arn:aws:iam::{ACCT}:user/{name}",
        "UserPolicyList": list(policies),
        "GroupList": groups or [],
        "AttachedManagedPolicies": [
            {"PolicyName": a.rsplit("/", 1)[-1], "PolicyArn": a} for a in managed or []
        ],
    }


def role(
    name: str, *policies: dict[str, Any], path: str = "/", service: str = "ec2.amazonaws.com"
) -> dict[str, Any]:
    return {
        "RoleName": name,
        "RoleId": f"AROA{name.upper():0<16}"[:20],
        "Arn": f"arn:aws:iam::{ACCT}:role{path}{name}",
        "Path": path,
        "RolePolicyList": list(policies),
        "AttachedManagedPolicies": [],
        "AssumeRolePolicyDocument": doc(
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ),
    }


def details(
    users: list[dict[str, Any]] | None = None,
    roles: list[dict[str, Any]] | None = None,
    groups: list[dict[str, Any]] | None = None,
) -> AuthorizationDetails:
    d = AuthorizationDetails(users=users or [], roles=roles or [], groups=groups or [])
    d.policy_documents[ADMIN_ARN] = doc(allow("*"))
    d.policy_names[ADMIN_ARN] = "AdministratorAccess"
    return d


def findings(a: ia.IamAnalysis, name: str) -> dict[str, ia.Finding]:
    return {f.rule.name: f for f in a.findings if f.principal_name == name}


# ------------------------------------------------------------------ rule table


def test_rule_table_is_well_formed() -> None:
    names = [r.name for r in ia.PRIVESC_RULES + ia.ATTACK_RULES + ia.ACTION_RULES]
    assert len(names) == len(set(names))
    for r in ia.PRIVESC_RULES + ia.ATTACK_RULES + ia.ACTION_RULES:
        assert r.category in ia.CATEGORIES and r.groups and r.description and r.reference
        assert all(":" in a for a in r.actions)
    catalog_ids = {e.check_id for e in default_catalog().active()}
    related = {*ia.USER_DEFAULT_CHECKS, *ia.TRUST_CHECKS.values()}
    related |= {c for v in (*ia.USER_CHECKS.values(), *ia.ROLE_CHECKS.values()) for c in v}
    assert related <= catalog_ids


@pytest.mark.parametrize("rule", ia.PRIVESC_RULES + ia.ATTACK_RULES, ids=lambda r: r.name)
def test_every_rule_fires_on_its_minimum_actions(rule: ia.Rule) -> None:
    """One action from each group is enough; dropping any group removes the finding."""
    granted = [g[0] for g in rule.groups]
    a = ia.analyse(details(users=[user("u", inline("p", allow(granted)))]), ACCT)
    assert rule.name in findings(a, "u")
    for i in range(len(rule.groups)):
        partial = [x for j, x in enumerate(granted) if j != i]
        if not partial:
            continue
        b = ia.analyse(details(users=[user("u", inline("p", allow(partial)))]), ACCT)
        assert rule.name not in findings(b, "u")


def test_findings_carry_attack_catalog_ids() -> None:
    a = ia.analyse(
        details(users=[user("u", inline("p", allow(["iam:PassRole", "ec2:RunInstances"])))]),
        ACCT,
    )
    row = findings(a, "u")["passrole_ec2"].as_resource()
    assert "ATK-PE-009" in row["attack_catalog_ids"]


def test_step_is_registered() -> None:
    assert "awsccr.shared.iam_analysis" in STEP_MODULES
    assert ia.iam_analysis in load_steps()


# ------------------------------------------------------------------ categories


def test_each_category() -> None:
    a = ia.analyse(
        details(
            users=[
                user(
                    "escalator",
                    inline(
                        "p", allow(["iam:CreatePolicyVersion", "iam:PassRole", "ec2:RunInstances"])
                    ),
                ),
                user("reader", inline("r", allow(["s3:GetObject", "secretsmanager:Get*"]))),
                user("sharer", inline("s", allow(["s3:PutBucketPolicy", "kms:PutKeyPolicy"]))),
                user("ec2ops", inline("w", allow("ec2:*"))),
                user("iamops", inline("w", allow("iam:*"))),
                user("keys", inline("k", allow(["sts:GetFederationToken"]))),
                user("plain", inline("n", allow("s3:ListAllMyBuckets"))),
            ]
        ),
        ACCT,
    )
    esc = findings(a, "escalator")
    assert {"create_policy_version", "passrole_ec2"} <= set(esc)
    assert esc["passrole_ec2"].matched_actions == ["iam:PassRole", "ec2:RunInstances"]
    assert esc["passrole_ec2"].severity_hint == "High"
    assert esc["create_policy_version"].related_check_ids == ["IAM-05"]

    reader = findings(a, "reader")["data_exfiltration_on_all_resources"]
    assert set(reader.matched_actions) == {"s3:GetObject", "secretsmanager:GetSecretValue"}
    assert reader.category == ia.DATA_EXFIL and reader.severity_hint == "Medium"

    sharer = findings(a, "sharer")["resource_policy_change_on_all_resources"]
    assert set(sharer.matched_actions) == {"s3:PutBucketPolicy", "kms:PutKeyPolicy"}

    ec2 = findings(a, "ec2ops")["service_wildcard_on_all_resources"]
    assert ec2.matched_actions == ["ec2:*"] and ec2.severity_hint == "Low"
    assert "passrole_ec2" not in findings(a, "ec2ops")  # no iam:PassRole
    iam = findings(a, "iamops")
    assert iam["service_wildcard_on_all_resources"].severity_hint == "Medium"
    assert "attach_user_policy" in iam and "credentials_exposure_on_all_resources" in iam

    keys = findings(a, "keys")["credentials_exposure_on_all_resources"]
    assert keys.matched_actions == ["sts:GetFederationToken"] and keys.severity_hint == "Low"

    assert findings(a, "plain") == {}
    assert a.principals[f"arn:aws:iam::{ACCT}:user/plain"].categories == set()


def test_alternatives_must_meet_every_group() -> None:
    partial = user("p", inline("x", allow(["iam:PassRole", "lambda:CreateFunction"])))
    full = user(
        "f",
        inline(
            "x", allow(["iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"])
        ),
    )
    a = ia.analyse(details(users=[partial, full]), ACCT)
    assert "passrole_lambda" not in findings(a, "p")
    assert findings(a, "f")["passrole_lambda"].matched_actions == [
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:CreateEventSourceMapping",
    ]


def test_group_inheritance() -> None:
    group = {
        "GroupName": "deployers",
        "GroupPolicyList": [inline("deploy", allow(["iam:PassRole", "cloudformation:*"]))],
        "AttachedManagedPolicies": [],
    }
    a = ia.analyse(details(users=[user("dev", groups=["deployers"])], groups=[group]), ACCT)
    f = findings(a, "dev")["passrole_cloudformation"]
    assert [s.label() for s in f.sources] == ["inline:deploy (via group deployers)"]
    row = f.as_resource()
    assert row["granting_policies"][0]["via_group"] == "deployers"


def test_not_action_allows_everything_not_listed() -> None:
    a = ia.analyse(
        details(
            users=[
                user("na", inline("na", {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))
            ]
        ),
        ACCT,
    )
    f = findings(a, "na")
    assert "attach_user_policy" not in f  # iam:* excluded
    assert "passrole_ec2" not in f
    assert "ssm_send_command" in f and "lambda_update_function_code" in f
    assert "s3:GetObject" in f["data_exfiltration_on_all_resources"].matched_actions
    infra = f["service_wildcard_on_all_resources"]
    assert infra.matched_actions == ["NotAction: iam:*"] and infra.severity_hint == "Medium"


def test_hidden_admin_via_not_action() -> None:
    """ATK-PE-018: Allow NotAction ["s3:*"] on "*" grants everything else, IAM included."""
    a = ia.analyse(
        details(
            users=[
                user(
                    "hidden",
                    inline("ro", {"Effect": "Allow", "NotAction": ["s3:*"], "Resource": "*"}),
                )
            ]
        ),
        ACCT,
    )
    f = findings(a, "hidden")
    assert {"attach_user_policy", "create_policy_version", "passrole_ec2"} <= set(f)
    assert f["attach_user_policy"].category == ia.PRIVESC
    infra = f["service_wildcard_on_all_resources"]
    assert infra.matched_actions == ["NotAction: s3:*"]
    assert ia.can_escalate(a, f"arn:aws:iam::{ACCT}:user/hidden")


def test_explicit_deny() -> None:
    a = ia.analyse(
        details(
            users=[
                user(
                    "denied",
                    inline(
                        "d",
                        allow("iam:CreateAccessKey"),
                        {"Effect": "Deny", "Action": "iam:Create*", "Resource": "*"},
                    ),
                ),
                user(
                    "scoped_deny",
                    inline(
                        "d",
                        allow("iam:CreateAccessKey"),
                        {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::*:user/x"},
                    ),
                ),
                user(
                    "cond_deny",
                    inline(
                        "d",
                        allow("iam:CreateAccessKey"),
                        {
                            "Effect": "Deny",
                            "Action": "iam:*",
                            "Resource": "*",
                            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}},
                        },
                    ),
                ),
            ]
        ),
        ACCT,
    )
    assert findings(a, "denied") == {}
    assert "create_access_key" in findings(a, "scoped_deny")
    assert "create_access_key" in findings(a, "cond_deny")


def test_conditions_are_flagged_not_honoured() -> None:
    cond = {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}
    a = ia.analyse(
        details(
            users=[
                user("c", inline("c", allow("ssm:SendCommand", Condition=cond))),
                user("u", inline("u", allow("ssm:SendCommand"))),
            ]
        ),
        ACCT,
    )
    assert findings(a, "c")["ssm_send_command"].as_resource()["conditional"] is True
    assert findings(a, "u")["ssm_send_command"].as_resource()["conditional"] is False


def test_scoped_vs_unscoped_pass_role() -> None:
    scoped = inline(
        "s",
        allow("iam:PassRole", f"arn:aws:iam::{ACCT}:role/app-role"),
        allow("ec2:RunInstances"),
    )
    a = ia.analyse(
        details(
            users=[
                user("scoped", scoped),
                user("wild", inline("w", allow(["iam:PassRole", "ec2:RunInstances"]))),
                user(
                    "allroles",
                    inline(
                        "a",
                        allow("iam:PassRole", "arn:aws:iam::*:role/*"),
                        allow("ec2:RunInstances"),
                    ),
                ),
            ]
        ),
        ACCT,
    )
    s = findings(a, "scoped")["passrole_ec2"].as_resource()
    assert s["passrole_scope"] == "scoped" and s["severity_hint"] == "Medium"
    assert s["resource_scope"] == "scoped"
    assert s["scoped_resources"] == [f"arn:aws:iam::{ACCT}:role/app-role"]
    w = findings(a, "wild")["passrole_ec2"].as_resource()
    assert w["passrole_scope"] == "*" and w["severity_hint"] == "High"
    assert findings(a, "allroles")["passrole_ec2"].as_resource()["passrole_scope"] == "*"
    # Scoped grants do not count for the "on all resources" categories.
    a2 = ia.analyse(
        details(users=[user("b", inline("b", allow("s3:GetObject", "arn:aws:s3:::b/*")))])
    )
    assert findings(a2, "b") == {}


def test_admin_dedupe_and_service_linked_skip() -> None:
    admin_user = user("boss", inline("extra", allow("iam:PassRole")), managed=[ADMIN_ARN])
    admin_role = role("power", inline("star", allow("*")), service="lambda.amazonaws.com")
    slr = role("AWSServiceRoleForX", inline("x", allow("*")), path="/aws-service-role/x/")
    a = ia.analyse(details(users=[admin_user], roles=[admin_role, slr]), ACCT)
    assert a.service_linked_skipped == 1
    assert all("AWSServiceRoleForX" not in arn for arn in a.principals)
    boss = findings(a, "boss")
    assert list(boss) == ["full_admin"]
    row = boss["full_admin"].as_resource()
    assert row["granting_policies_text"] == "managed:AdministratorAccess"
    assert row["related_check_ids"] == ["IAM-05", "IAM-06"] and row["severity_hint"] == "High"
    power = findings(a, "power")["full_admin"].as_resource()
    assert power["related_check_ids"] == ["IAM-06", "LAMBDA-02"]
    assert {p.name for p in a.admins} == {"boss", "power"}
    arn = f"arn:aws:iam::{ACCT}:role/power"
    assert ia.role_capabilities(a, arn) == {"full_admin"} and ia.can_escalate(a, arn)
    assert ia.role_capabilities(a, "arn:aws:iam::123456789012:role/none") == set()
    p = ia.principal(a, arn)
    assert p is not None and p.as_dict()["trusted_services"] == ["lambda.amazonaws.com"]


def test_unevaluated_managed_policy_is_listed() -> None:
    arn = f"arn:aws:iam::{ACCT}:policy/missing"
    a = ia.analyse(details(users=[user("m", managed=[arn])]), ACCT)
    assert a.principals[f"arn:aws:iam::{ACCT}:user/m"].unevaluated_policies == [arn]


# ------------------------------------------------------------------ the step


def run_shell(session: AccountSession) -> RunResult:
    info = RunInfo(
        client="Acme",
        accounts=[{"name": session.name, "account_id": ACCT, "regions": [REGION]}],
        regions=[REGION],
        global_home_region=REGION,
        started_at="2026-01-01T00:00:00Z",
    )
    return RunResult(info=info, outcomes=[])


@pytest.fixture
def offline_session() -> AccountSession:
    return AccountSession(boto3.Session(region_name=REGION), name="test", home_region=REGION)


def ctx(cache: CollectorCache) -> PostContext:
    return PostContext(cache, ChecksConfig(), PostOptions())


def test_iam_not_run_is_not_collected(offline_session: AccountSession) -> None:
    run = run_shell(offline_session)
    ia.iam_analysis(run, ctx(CollectorCache()))
    out = run.artifacts["iam_analysis"]
    assert out["resources"] == [] and out["errors"] == [] and out["accounts_analysed"] == []
    assert out["not_collected"] == [
        {"source": ia.SOURCE, "account_id": ACCT, "region": "global", "reason": ia.NOT_USED}
    ]
    cache = CollectorCache()
    cache.get(IamCollector, offline_session, REGION)  # used, but details never fetched
    run = run_shell(offline_session)
    ia.iam_analysis(run, ctx(cache))
    assert run.artifacts["iam_analysis"]["not_collected"][0]["reason"] == ia.NOT_FETCHED
    assert run.summary_extras["iam_analysis"]["not_collected"] == 1


def test_access_denied_is_an_error(offline_session: AccountSession) -> None:
    cache = CollectorCache()
    col = cache.get(IamCollector, offline_session, REGION)

    def fail() -> Any:
        raise AccessDenied("iam", "GetAccountAuthorizationDetails", "AccessDenied", "no")

    with pytest.raises(AccessDenied):
        col.memo(ia.MEMO_KEY, fail)
    run = run_shell(offline_session)
    ia.iam_analysis(run, ctx(cache))
    out = run.artifacts["iam_analysis"]
    assert out["errors"] == [
        {
            "source": ia.SOURCE,
            "account_id": ACCT,
            "region": "global",
            "error_type": "AccessDenied",
            "operation": "iam:GetAccountAuthorizationDetails",
        }
    ]
    assert out["resources"] == [] and run.summary_extras["iam_analysis"]["errors"] == 1


def registered(*ids: str) -> list[RegisteredCheck]:
    found = [c for c in discover(default_catalog()) if c.entry.check_id in ids]
    assert {c.entry.check_id for c in found} == set(ids)
    return found


def test_end_to_end(session: AccountSession, tmp_path: Path) -> None:
    iam = boto3.client("iam", region_name=REGION)
    iam.create_user(UserName="alice-admin")
    admin = iam.create_policy(
        PolicyName="acme-admin-policy", PolicyDocument=json.dumps(doc(allow("*")))
    )["Policy"]["Arn"]
    iam.attach_user_policy(UserName="alice-admin", PolicyArn=admin)
    iam.create_user(UserName="bob-builder")
    pol = iam.create_policy(
        PolicyName="acme-deploy-policy",
        PolicyDocument=json.dumps(
            doc(
                allow(
                    [
                        "iam:PassRole",
                        "lambda:CreateFunction",
                        "lambda:InvokeFunction",
                        "s3:GetObject",
                    ]
                )
            )
        ),
    )["Policy"]["Arn"]
    iam.create_group(GroupName="acme-builders")
    iam.attach_group_policy(GroupName="acme-builders", PolicyArn=pol)
    iam.add_user_to_group(GroupName="acme-builders", UserName="bob-builder")
    iam.create_role(
        RoleName="acme-ci-role",
        AssumeRolePolicyDocument=json.dumps(
            doc(
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "codebuild.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            )
        ),
    )
    iam.put_role_policy(
        RoleName="acme-ci-role",
        PolicyName="acme-ci-inline",
        PolicyDocument=json.dumps(doc(allow("ssm:SendCommand"))),
    )

    run = execute(
        registered("IAM-05", "IAM-06"),
        [AccountTarget(session, [REGION])],
        client="Acme",
        config=ChecksConfig(),
    )
    out = run.artifacts["iam_analysis"]
    assert out["not_collected"] == [] and out["errors"] == []
    assert out["accounts_analysed"] == [ACCT]
    rows = {(r["resource_name"], r["rule"]): r for r in out["resources"]}
    assert rows[("alice-admin", "full_admin")]["severity_hint"] == "High"
    assert not any(n == "alice-admin" and r != "full_admin" for n, r in rows)
    bob = rows[("bob-builder", "passrole_lambda")]
    assert bob["passrole_scope"] == "*"
    assert "managed:acme-deploy-policy (via group acme-builders)" in bob["granting_policies_text"]
    assert ("bob-builder", "data_exfiltration_on_all_resources") in rows
    assert rows[("acme-ci-role", "ssm_send_command")]["resource_type"] == "iam-role"
    assert {a["principal_name"] for a in out["admins"]} == {"alice-admin"}
    assert run.summary_extras["iam_analysis"]["admins"] == 1
    assert run.summary_extras["iam_analysis"]["findings_by_category"][ia.FULL_ADMIN] == 1
    ops = {f"{o.service}.{o.method}" for o in RECORDER.operations()}
    assert "iam.get_account_authorization_details" in ops  # fetched by the checks

    run_dir = write_run(run, tmp_path / "out", timestamp="20260101T000000Z")
    written = json.loads((run_dir / "iam_analysis.json").read_text())
    assert written["counts"] == out["counts"] and written["principals"]
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["iam_analysis"]["principals_analysed"] == len(out["principals"])
    with (run_dir / "iam_analysis.csv").open() as f:
        csv_rows = list(csv.DictReader(f))
    assert len(csv_rows) == len(out["resources"])
    assert {"category", "rule", "severity_hint", "passrole_scope", "granting_policies_text"} <= set(
        csv_rows[0]
    )
    assert "principals" not in csv_rows[0]

    result = mask_run(run_dir, tmp_path / "masked", tmp_path / "vault" / "map.json")
    assert result.problems == []
    for name in ("iam_analysis.json", "iam_analysis.csv"):
        text = (result.masked_dir / name).read_text()
        for real in (
            "alice-admin",
            "bob-builder",
            "acme-deploy-policy",
            "acme-builders",
            "acme-ci-role",
            "acme-ci-inline",
            "acme-admin-policy",
            ACCT,
        ):
            assert real not in text, (name, real)
        assert "full_admin" in text and "passrole_lambda" in text


def test_mask_keeps_aws_managed_policy_names() -> None:
    a = ia.analyse(
        details(users=[user("carol-ops", inline("carol-inline", allow("*")), managed=[ADMIN_ARN])]),
        ACCT,
    )
    report = ia.Report(a, [ACCT])
    found = collect([report.document()])
    assert {"carol-ops", "carol-inline"} <= set(found.names)
    assert "AdministratorAccess" in found.keep and "AdministratorAccess" not in found.names
