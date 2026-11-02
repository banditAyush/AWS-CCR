"""Attack paths / toxic combinations (D-082): fixture-based runs, no AWS calls."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import boto3
import pytest

from awsccr.core.catalog import default_catalog
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckError, CheckResult, Resource, Status
from awsccr.core.postprocess import STEP_MODULES, PostContext, PostOptions, load_steps
from awsccr.core.runner import CheckOutcome, RunInfo, RunResult
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import collect, mask_run
from awsccr.rating import resolve
from awsccr.reporting.output import write_run
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.services.ecs.collector import EcsCollector
from awsccr.services.iam.collector import IamCollector
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.shared import attack_catalog, exposure
from awsccr.shared import attack_paths as ap
from awsccr.shared import iam_analysis as ia
from tests.conftest import FAKE_ACCOUNT
from tests.shared.test_iam_analysis import ADMIN_ARN, allow, details, inline, role, user

REGION = "us-east-1"
ACCT = FAKE_ACCOUNT
T = "2026-01-01T00:00:00Z"


# ------------------------------------------------------------------ fixtures


@pytest.fixture
def offline() -> AccountSession:
    return AccountSession(boto3.Session(region_name=REGION), name="test", home_region=REGION)


def res(
    rtype: str,
    rid: str,
    *,
    name: str = "",
    arn: str = "",
    region: str | None = REGION,
    compliant: bool = False,
    reason: str = "bad.",
    mute: dict[str, Any] | None = None,
    **details_: Any,
) -> Resource:
    r = Resource(
        resource_type=rtype,
        name=name or rid,
        id=rid,
        account_id=ACCT,
        region=region,
        compliant=compliant,
        reason=reason,
        arn=arn,
        details=dict(details_),
    )
    r.mute = mute
    return r


def outcome(check_id: str, *resources: Resource, errors: int = 0) -> CheckOutcome:
    entry = default_catalog().get(check_id)
    result = CheckResult(
        check_id=check_id,
        resources=list(resources),
        account_id=ACCT,
        region=resources[0].region if resources else REGION,
        errors=[CheckError("AccessDenied", "no", ACCT, REGION)] * errors,
    )
    status = Status.VULNERABLE if any(not r.compliant for r in resources) else Status.ERROR
    return CheckOutcome(entry, resolve(entry, None), status, "", [result], T, T)


def make_run(*outcomes: CheckOutcome) -> RunResult:
    info = RunInfo(
        client="Acme",
        accounts=[{"name": "test", "account_id": ACCT, "regions": [REGION]}],
        regions=[REGION],
        global_home_region=REGION,
        started_at=T,
        ended_at=T,
    )
    return RunResult(info=info, outcomes=list(outcomes))


def ctx(cache: CollectorCache) -> PostContext:
    return PostContext(cache, ChecksConfig(), PostOptions())


def exposure_row(
    rtype: str, rid: str, exposure_type: str, *, name: str = "", arn: str = "", **extra: Any
) -> dict[str, Any]:
    return {
        "resource_type": rtype,
        "resource_name": name or rid,
        "resource_id": rid,
        "resource_arn": arn,
        "account_id": ACCT,
        "region": REGION,
        "exposure_type": exposure_type,
        "endpoint": extra.pop("endpoint", ""),
        "open_ports": extra.pop("open_ports", []),
        "auth": extra.pop("auth", ""),
        "related_check_ids": extra.pop("related", []),
        **extra,
    }


def with_exposure(run: RunResult, *rows: dict[str, Any]) -> RunResult:
    run.artifacts["exposure"] = {
        "resources": list(rows),
        "not_collected": [],
        "errors": [],
        "counts": {},
    }
    return run


def with_iam(cache: CollectorCache, session: AccountSession, run: RunResult, **kw: Any) -> None:
    """Seed authorization details and run the real IAM analysis step (D-081)."""
    iam = cache.get(IamCollector, session, REGION)
    iam.memo(ia.MEMO_KEY, lambda: details(**kw))
    ia.iam_analysis(run, ctx(cache))


def admin_role(name: str, profile: str | None = None) -> dict[str, Any]:
    r = role(name)
    r["AttachedManagedPolicies"] = [{"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}]
    if profile:
        r["InstanceProfileList"] = [{"Arn": profile}]
    return r


def by_rule(run: RunResult) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for p in run.artifacts["attack_paths"]["resources"]:
        out.setdefault(p["rule"], []).append(p)
    return out


def gaps(run: RunResult, rule: str) -> list[dict[str, str]]:
    for n in run.artifacts["attack_paths"]["not_evaluated"]:
        if n["rule"] == rule:
            return list(n["gaps"])
    return []


# ------------------------------------------------------------------ rule table


def test_rule_table_is_well_formed() -> None:
    names = [r.name for r in ap.RULES]
    assert len(names) == len(set(names))
    catalog = {e.check_id for e in default_catalog().active()}
    for r in ap.RULES:
        assert r.severity in ap.SEVERITIES and r.title and r.narrative
        assert r.entry in ap.ENTRY_KINDS
        assert set(r.requires) | set(r.excludes) <= set(ap.CONDITIONS)
        for inp in ap.rule_inputs(r):
            kind, _, name = inp.partition(":")
            assert kind in {"exposure", "check", "iam", "collector"}
            if kind == "check":
                assert name in catalog, inp


def test_step_is_registered_after_exposure_and_iam() -> None:
    assert "awsccr.shared.attack_paths" in STEP_MODULES
    steps = load_steps()
    assert steps.index(ap.attack_paths) > steps.index(exposure.exposure_inventory)
    assert steps.index(ap.attack_paths) > steps.index(ia.iam_analysis)


def test_admin_ports() -> None:
    assert ap.admin_ports(["tcp/22 from 0.0.0.0/0", "tcp/443 from ::/0"]) == [
        "tcp/22 from 0.0.0.0/0"
    ]
    assert ap.admin_ports(["tcp/3000-4000 from 0.0.0.0/0"]) == ["tcp/3000-4000 from 0.0.0.0/0"]
    assert ap.admin_ports(["all traffic from 0.0.0.0/0"]) == ["all traffic from 0.0.0.0/0"]
    assert ap.admin_ports(["tcp/all from 0.0.0.0/0"]) == ["tcp/all from 0.0.0.0/0"]
    assert ap.admin_ports(["udp/22 from 0.0.0.0/0", "tcp/80 from 0.0.0.0/0"]) == []


# ------------------------------------------------------------------ EC2


def instance(iid: str, name: str, *, tokens: str, profile: str = "") -> dict[str, Any]:
    ip = "203.0.113.10" if iid.endswith("0") else "203.0.113.11"
    inst: dict[str, Any] = {
        "InstanceId": iid,
        "State": {"Name": "running"},
        "PublicIpAddress": ip,
        "SecurityGroups": [{"GroupId": "sg-0123456789abcdef0"}],
        "NetworkInterfaces": [],
        "MetadataOptions": {"HttpTokens": tokens, "HttpEndpoint": "enabled"},
        "Tags": [{"Key": "Name", "Value": name}],
    }
    if profile:
        inst["IamInstanceProfile"] = {"Arn": profile}
    return inst


def ssh_open_group() -> dict[str, Any]:
    return {
        "GroupId": "sg-0123456789abcdef0",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [],
            }
        ],
    }


def test_ec2_paths(offline: AccountSession) -> None:
    profile = f"arn:aws:iam::{ACCT}:instance-profile/web-profile"
    calm = f"arn:aws:iam::{ACCT}:instance-profile/calm-profile"
    v1 = "i-0aaaaaaaaaaaaaaa0"
    v2 = "i-0bbbbbbbbbbbbbbb1"
    cache = CollectorCache()
    ec2 = cache.get(Ec2Collector, offline, REGION)
    ec2.memo(
        "instances",
        lambda: [
            instance(v1, "web-frontend", tokens="optional", profile=profile),
            instance(v2, "batch-worker", tokens="required", profile=calm),
        ],
    )
    ec2.memo("security_groups", lambda: [ssh_open_group()])
    secrets = res(
        "ec2-instance",
        v1,
        name="web-frontend",
        arn=f"arn:aws:ec2:{REGION}:{ACCT}:instance/{v1}",
        reason="Possible secrets in user data: aws_access_key_id.",
    )
    imds = res("ec2-instance", v1, arn=secrets.arn, mute={"entry": 1, "expires": "2099-01-01"})
    run = make_run(outcome("EC2-05", secrets), outcome("EC2-04", imds))
    with_iam(
        cache,
        offline,
        run,
        roles=[admin_role("web-admin-role", profile), admin_role("batch-admin-role", calm)],
    )
    exposure.exposure_inventory(run, ctx(cache))
    ap.attack_paths(run, ctx(cache))
    paths = by_rule(run)

    [crit] = paths["ec2_imdsv1_privileged_role"]
    assert crit["severity"] == "Critical" and crit["resource_id"] == v1
    assert [s["stage"] for s in crit["steps"]] == ["entry", "weakness", "privilege", "target"]
    assert crit["steps"][1]["check_id"] == "EC2-04"
    assert crit["steps"][2]["resource_name"] == "web-admin-role"
    assert crit["steps"][2]["resource_arn"] == f"arn:aws:iam::{ACCT}:role/web-admin-role"
    assert "web-frontend" in crit["narrative"] and "web-admin-role" in crit["narrative"]
    assert "administrator access" in crit["narrative"]
    # The EC2-04 resource is an accepted risk: the path stays, marked.
    assert crit["includes_accepted_risk"] is True and crit["steps"][1]["muted"] is True
    assert crit["id"].startswith("AP-") and len(crit["id"]) == 19

    # IMDSv1 instance is excluded from the plain "admin role" rule; the IMDSv2 one is not.
    [admin] = paths["ec2_admin_role"]
    assert admin["resource_id"] == v2 and admin["severity"] == "High"
    assert admin["includes_accepted_risk"] is False

    port = {p["resource_id"] for p in paths["ec2_admin_port_privileged_role"]}
    assert port == {v1, v2}
    [secret] = paths["ec2_user_data_secrets"]
    assert secret["resource_id"] == v1 and "aws_access_key_id" in secret["narrative"]

    summary = run.summary_extras["attack_paths"]
    assert summary["total"] == len(run.artifacts["attack_paths"]["resources"])
    assert summary["by_severity"] == {"Critical": 1, "High": 4}
    # Severity order: Critical first.
    assert run.artifacts["attack_paths"]["resources"][0]["severity"] == "Critical"


def test_ec2_without_iam_analysis_is_not_evaluated(offline: AccountSession) -> None:
    cache = CollectorCache()
    ec2 = cache.get(Ec2Collector, offline, REGION)
    ec2.memo("instances", lambda: [instance("i-0aaaaaaaaaaaaaaa0", "web", tokens="optional")])
    ec2.memo("security_groups", lambda: [ssh_open_group()])
    run = make_run()
    exposure.exposure_inventory(run, ctx(cache))
    ap.attack_paths(run, ctx(cache))
    assert run.artifacts["attack_paths"]["resources"] == []
    [g] = [g for g in gaps(run, "ec2_imdsv1_privileged_role") if g["input"] == "iam"]
    assert g["reason"] == "IAM analysis not produced by this run"
    assert any(g["input"] == "check:EC2-05" for g in gaps(run, "ec2_user_data_secrets"))


# ------------------------------------------------------------------ Lambda


def test_lambda_url_paths(offline: AccountSession) -> None:
    cache = CollectorCache()
    lam = cache.get(LambdaCollector, offline, REGION)
    fns = {
        "orders-api": "fn-escalate-role",
        "reports-api": "fn-reader-role",
        "private-api": "fn-escalate-role",
    }
    lam.memo(
        "functions",
        lambda: [
            {
                "FunctionName": n,
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCT}:function:{n}",
                "Role": f"arn:aws:iam::{ACCT}:role/{r}",
            }
            for n, r in fns.items()
        ],
    )
    for n in fns:
        auth = "AWS_IAM" if n == "private-api" else "NONE"
        lam.memo(
            ("urls", n),
            lambda auth=auth: [
                {"FunctionUrl": "https://abc.lambda-url.us-east-1.on.aws/", "AuthType": auth}
            ],
        )
    run = make_run()
    with_iam(
        cache,
        offline,
        run,
        roles=[
            role("fn-escalate-role", inline("p", allow(["iam:PassRole", "ec2:RunInstances"]))),
            role("fn-reader-role", inline("r", allow("secretsmanager:GetSecretValue"))),
        ],
    )
    exposure.exposure_inventory(run, ctx(cache))
    ap.attack_paths(run, ctx(cache))
    paths = by_rule(run)
    [crit] = paths["lambda_url_privileged_role"]
    assert crit["resource_name"] == "orders-api" and crit["severity"] == "Critical"
    assert "passrole_ec2" in crit["narrative"]
    [data] = paths["lambda_url_data_role"]
    assert data["resource_name"] == "reports-api" and data["severity"] == "High"
    assert "read data on all resources" in data["narrative"]
    assert all(p["resource_name"] != "private-api" for ps in paths.values() for p in ps)


# ------------------------------------------------------------------ data stores


def test_s3_paths_and_mutes(offline: AccountSession) -> None:
    arn = "arn:aws:s3:::acme-logs"
    run = make_run(
        outcome("S3-04", res("s3-bucket", "acme-logs", arn=arn, reason="Versioning is disabled.")),
        outcome(
            "S3-08",
            res("s3-bucket", "acme-logs", arn=arn, mute={"entry": 2, "expires": "2099-01-01"}),
        ),
        outcome(
            "CT-09",
            res(
                "cloudtrail-trail",
                f"arn:aws:cloudtrail:{REGION}:{ACCT}:trail/main-trail",
                name="main-trail",
                arn=f"arn:aws:cloudtrail:{REGION}:{ACCT}:trail/main-trail",
                s3_bucket="acme-logs",
            ),
        ),
    )
    with_exposure(run, exposure_row("s3-bucket", "acme-logs", "public_bucket", arn=arn))
    ap.attack_paths(run, ctx(CollectorCache()))
    paths = by_rule(run)
    [weak] = paths["s3_public_weak_bucket"]
    assert weak["severity"] == "Medium"
    assert {s["check_id"] for s in weak["steps"]} == {"", "S3-04", "S3-08"}
    assert weak["includes_accepted_risk"] is True
    [trail] = paths["s3_public_cloudtrail_bucket"]
    assert trail["severity"] == "High" and "main-trail" in trail["narrative"]
    assert trail["steps"][-1]["stage"] == "target"
    assert trail["includes_accepted_risk"] is False
    # S3-07 did not run: listed as a gap for the weak-bucket rule, never silently skipped.
    assert {
        "input": "check:S3-07",
        "account_id": "",
        "region": "",
        "reason": "check S3-07 not in this run",
    } in gaps(run, "s3_public_weak_bucket")


def test_public_data_stores_join_by_arn_and_composite() -> None:
    rds_arn = f"arn:aws:rds:{REGION}:{ACCT}:db:customers-db"
    run = make_run(
        # RDS checks use DbiResourceId as the id: joined by ARN.
        outcome("RDS-10", res("rds-instance", "db-ABCDEFGHIJKLMNOP", arn=rds_arn)),
        # Redshift ARN differs (namespace ARN): joined by (account, region, type, id).
        outcome(
            "REDSHIFT-03",
            res(
                "redshift-cluster",
                "analytics",
                arn=f"arn:aws:redshift:{REGION}:{ACCT}:namespace:abc",
                reason="Security group allows 0.0.0.0/0.",
            ),
        ),
        outcome("RDS-02", res("rds-instance", "other", arn="arn:other", compliant=True)),
        outcome("REDSHIFT-01"),
        outcome("EMR-02"),
    )
    with_exposure(
        run,
        exposure_row("rds-instance", "customers-db", "public_db", arn=rds_arn),
        exposure_row(
            "redshift-cluster",
            "analytics",
            "public_cluster",
            arn=f"arn:aws:redshift:{REGION}:{ACCT}:cluster:analytics",
        ),
        exposure_row(
            "mq-broker", "b-1", "public_broker", name="orders-mq", open_ports=["tcp/5671 from ::/0"]
        ),
    )
    ap.attack_paths(run, ctx(CollectorCache()))
    paths = by_rule(run)
    assert [p["resource_name"] for p in paths["data_store_public_unencrypted"]] == ["customers-db"]
    open_sg = {p["resource_name"]: p for p in paths["data_store_public_open_sg"]}
    assert set(open_sg) == {"analytics", "orders-mq"}
    assert open_sg["analytics"]["steps"][1]["check_id"] == "REDSHIFT-03"
    assert open_sg["orders-mq"]["steps"][1]["source"] == "exposure"
    assert "tcp/5671" in open_sg["orders-mq"]["narrative"]


def test_match_prefers_arn_then_composite(offline: AccountSession) -> None:
    a = res("rds-instance", "db-1", arn="arn:aws:rds:us-east-1:123456789012:db:a")
    b = res("rds-instance", "db-2", arn="arn:aws:rds:us-east-1:123456789012:db:b")
    g = ap.Graph(make_run(outcome("RDS-10", a, b)), ctx(CollectorCache()))
    ident = {**ap.ident_of(b), "resource_id": "db-1"}
    assert g.match("RDS-10", ident) == [b]  # ARN wins over a matching composite key
    assert g.match("RDS-10", {**ident, "resource_arn": ""}) == [a]
    assert g.match("RDS-10", {**ident, "resource_arn": "arn:unknown"}) == [a]
    assert g.match("RDS-10", {**ident, "resource_arn": "", "resource_id": "x"}) == []


def test_public_snapshots() -> None:
    snap = "snap-0123456789abcdef0"
    run = make_run(
        outcome(
            "EC2-01",
            res(
                "ebs-snapshot",
                snap,
                arn=f"arn:aws:ec2:{REGION}::snapshot/{snap}",
                encrypted=False,
                reason="Snapshot is public; NOT encrypted.",
            ),
        ),
        # No ARN on the check side: joined through the ec2-ami -> ami type alias.
        outcome(
            "EC2-03",
            res("ami", "ami-0123456789abcdef0", encrypted=True),
            res("ami", "ami-0fedcba9876543210", encrypted=False),
        ),
        outcome("RDS-03"),
    )
    with_exposure(
        run,
        exposure_row(
            "ebs-snapshot", snap, "public_snapshot", arn=f"arn:aws:ec2:{REGION}::snapshot/{snap}"
        ),
        exposure_row("ec2-ami", "ami-0123456789abcdef0", "public_ami", name="golden"),
        exposure_row("ec2-ami", "ami-0fedcba9876543210", "public_ami", name="legacy"),
    )
    ap.attack_paths(run, ctx(CollectorCache()))
    found = {p["resource_name"] for p in by_rule(run)["snapshot_public_unencrypted"]}
    assert found == {snap, "legacy"}
    assert gaps(run, "snapshot_public_unencrypted") == []


# ------------------------------------------------------------------ containers


def test_ecs_paths_and_missing_task_definition(offline: AccountSession) -> None:
    cluster = f"arn:aws:ecs:{REGION}:{ACCT}:cluster/prod"
    td1 = f"arn:aws:ecs:{REGION}:{ACCT}:task-definition/web:3"
    td2 = f"arn:aws:ecs:{REGION}:{ACCT}:task-definition/jobs:1"
    svc = f"arn:aws:ecs:{REGION}:{ACCT}:service/prod/web"
    svc2 = f"arn:aws:ecs:{REGION}:{ACCT}:service/prod/jobs"
    cache = CollectorCache()
    ecs = cache.get(EcsCollector, offline, REGION)
    ecs.memo("cluster_arns", lambda: [cluster])
    public = {"awsvpcConfiguration": {"assignPublicIp": "ENABLED", "securityGroups": []}}
    ecs.memo(
        ("services", cluster),
        lambda: [
            {
                "serviceArn": svc,
                "serviceName": "web",
                "taskDefinition": td1,
                "networkConfiguration": public,
            },
            {
                "serviceArn": svc2,
                "serviceName": "jobs",
                "taskDefinition": td2,
                "networkConfiguration": public,
            },
        ],
    )
    ecs.memo(
        ("task_definition", td1),
        lambda: {"taskDefinitionArn": td1, "taskRoleArn": f"arn:aws:iam::{ACCT}:role/task-admin"},
    )
    run = make_run(
        outcome("ECS-08", res("ecs-task-definition", td1, name="web:3", arn=td1)),
    )
    with_iam(cache, offline, run, roles=[admin_role("task-admin")])
    exposure.exposure_inventory(run, ctx(cache))
    ap.attack_paths(run, ctx(cache))
    paths = by_rule(run)
    [role_path] = paths["ecs_public_privileged_role"]
    assert role_path["resource_name"] == "web"
    assert role_path["steps"][1]["resource_name"] == "task-admin"
    [priv] = paths["ecs_public_privileged_container"]
    assert priv["steps"][1]["resource_arn"] == td1
    # The jobs service's task definition was never fetched: reported, not dropped.
    assert {
        "input": "collector:ecs_task_definition",
        "account_id": ACCT,
        "region": REGION,
        "reason": "task definition not fetched",
    } in gaps(run, "ecs_public_privileged_role")


def test_eks_public_with_admin_nodes() -> None:
    ng = res(
        "eks-nodegroup",
        "ng-arn",
        name="prod/workers",
        cluster="prod",
        role_arn=f"arn:aws:iam::{ACCT}:role/node-role",
        role_name="node-role",
        admin_policies=["AdministratorAccess (managed)"],
    )
    other = res("eks-nodegroup", "ng2", name="dev/workers", cluster="dev", admin_policies=["x"])
    run = make_run(outcome("EKS-05", ng, other))
    with_exposure(
        run,
        exposure_row(
            "eks-cluster",
            "prod",
            "eks_public_endpoint",
            arn=f"arn:aws:eks:{REGION}:{ACCT}:cluster/prod",
        ),
    )
    ap.attack_paths(run, ctx(CollectorCache()))
    [path] = by_rule(run)["eks_public_admin_nodes"]
    assert path["severity"] == "High" and "node-role" in path["narrative"]
    assert [s["resource_name"] for s in path["steps"]] == ["prod", "prod/workers"]


# ------------------------------------------------------------------ IAM


def test_iam_identity_paths(offline: AccountSession) -> None:
    boss = f"arn:aws:iam::{ACCT}:user/boss"
    intern = f"arn:aws:iam::{ACCT}:user/intern"
    vendor = f"arn:aws:iam::{ACCT}:role/vendor-role"
    admin_user = user("boss", managed=[ADMIN_ARN])
    run = make_run(
        outcome("IAM-04", res("iam-user", "boss", arn=boss, region=None)),
        outcome(
            "IAM-08",
            res(
                "iam-access-key",
                "boss/****ABCD",
                name="boss ****ABCD",
                arn=boss,
                region=None,
                reason="Key is old.",
                user="boss",
            ),
            res("iam-access-key", "intern/****WXYZ", arn=intern, region=None),
        ),
        outcome("IAM-10", res("iam-role", "AROAVENDOR", name="vendor-role", arn=vendor)),
    )
    cache = CollectorCache()
    with_iam(
        cache,
        offline,
        run,
        users=[admin_user, user("intern", inline("r", allow("s3:ListAllMyBuckets")))],
        roles=[role("vendor-role", inline("p", allow("iam:AttachRolePolicy")))],
    )
    ap.attack_paths(run, ctx(cache))
    paths = by_rule(run)
    [mfa] = paths["iam_console_no_mfa_privileged"]
    assert mfa["severity"] == "Critical" and mfa["region"] == "global"
    assert [s["stage"] for s in mfa["steps"]] == ["entry", "privilege", "target"]
    [key] = paths["iam_old_key_admin"]
    assert key["resource_id"] == "boss/****ABCD" and "Key is old" in key["narrative"]
    assert key["narrative"].startswith("IAM user boss has an old access key")
    [cross] = paths["iam_cross_account_privileged"]
    assert cross["severity"] == "Critical" and "attach_role_policy" in cross["narrative"]


def test_detection_annotates_and_undetected_sorts_first(offline: AccountSession) -> None:
    """D-092: every path carries detection; undetected paths lead within a severity."""
    boss = f"arn:aws:iam::{ACCT}:user/boss"
    vendor = f"arn:aws:iam::{ACCT}:role/vendor-role"
    run = make_run(
        outcome("IAM-04", res("iam-user", "boss", arn=boss, region=None)),
        outcome("IAM-10", res("iam-role", "AROAVENDOR", name="vendor-role", arn=vendor)),
        # Regional: no trail logs us-east-1. Account level: global events logged, GuardDuty on.
        outcome("CT-04", res("cloudtrail-region-coverage", "cov", reason="No trail.")),
        outcome("CT-02", res("cloudtrail-global-service-events", "gse", region=None,
                             compliant=True, reason="ok")),
        outcome("GUARDDUTY-01", res("guardduty-detector", "det", compliant=True, reason="ok")),
    )  # fmt: skip
    cache = CollectorCache()
    with_iam(
        cache,
        offline,
        run,
        users=[user("boss", managed=[ADMIN_ARN])],
        roles=[role("vendor-role", inline("p", allow("iam:AttachRolePolicy")))],
    )
    ap.attack_paths(run, ctx(cache))
    doc = run.artifacts["attack_paths"]
    crit = [p for p in doc["resources"] if p["severity"] == "Critical"]
    assert [p["rule"] for p in crit] == [
        "iam_cross_account_privileged",  # us-east-1: CloudTrail not logging -> first
        "iam_console_no_mfa_privileged",  # global: visible
    ]
    cross, mfa = crit
    assert cross["undetected"] is True and cross["detection_unknown"] is False
    assert cross["detection"]["posture"]["cloudtrail"] == "not_logged"
    assert cross["detection"]["summary"].startswith("Likely unnoticed")
    assert mfa["undetected"] is False and mfa["detection_unknown"] is False
    assert mfa["detection"]["scope"] == "account"
    assert mfa["detection"]["summary"].startswith("Would be visible to CloudTrail and GuardDuty")
    for p in doc["resources"]:
        assert {"undetected", "detection_unknown", "attack_catalog_ids", "detection"} <= set(p)
        assert p["attack_catalog_ids"] == attack_catalog.ids_for(f"ap:{p['rule']}")
        assert p["detection"]["seen_by"]
    assert mfa["attack_catalog_ids"]
    undetected = sum(1 for p in doc["resources"] if p["undetected"])
    assert undetected and doc["undetected"] == undetected
    assert run.summary_extras["attack_paths"]["undetected"] == undetected
    assert {(r["region"], r["cloudtrail"]) for r in doc["detection_posture"]} == {
        ("global", "logged"),
        (REGION, "not_logged"),
    }


# ------------------------------------------------------------------ coverage


def test_nothing_collected_lists_every_rule(offline: AccountSession) -> None:
    run = make_run()
    ap.attack_paths(run, ctx(CollectorCache()))
    doc = run.artifacts["attack_paths"]
    assert doc["resources"] == [] and doc["counts"] == {}
    assert {n["rule"] for n in doc["not_evaluated"]} == {r.name for r in ap.RULES}
    inputs = {g["input"] for n in doc["not_evaluated"] for g in n["gaps"]}
    assert {"exposure", "iam", "check:IAM-04", "check:EC2-05"} <= inputs
    assert run.summary_extras["attack_paths"] == {
        "total": 0,
        "by_severity": {},
        "not_evaluated": len(ap.RULES),
        "undetected": 0,
        "detection_unknown": 0,
    }
    assert [r["rule"] for r in doc["rules"]] == [r.name for r in ap.RULES]


def test_partial_coverage_reasons(offline: AccountSession) -> None:
    run = make_run(outcome("IAM-04", errors=1))
    run.artifacts["exposure"] = {
        "resources": [],
        "not_collected": [
            {"source": "ec2_instances", "account_id": ACCT, "region": REGION, "reason": "nf"}
        ],
        "errors": [
            {
                "source": "lambda_functions",
                "account_id": ACCT,
                "region": REGION,
                "error_type": "AccessDenied",
                "operation": "lambda:list_functions",
            }
        ],
    }
    run.artifacts["iam_analysis"] = {
        "principals": [],
        "accounts_analysed": [],
        "not_collected": [{"account_id": ACCT, "reason": "data not fetched"}],
        "errors": [],
    }
    ap.attack_paths(run, ctx(CollectorCache()))
    ec2 = gaps(run, "ec2_admin_role")
    assert {
        "input": "exposure:ec2_instances",
        "account_id": ACCT,
        "region": REGION,
        "reason": "nf",
    } in ec2
    assert {
        "input": "iam",
        "account_id": ACCT,
        "region": "global",
        "reason": "IAM analysis: data not fetched",
    } in ec2
    lam = gaps(run, "lambda_url_privileged_role")
    assert any("AccessDenied lambda:list_functions" in g["reason"] for g in lam)
    iam = gaps(run, "iam_console_no_mfa_privileged")
    assert any(g["reason"] == "check IAM-04 reported 1 error(s)" for g in iam)


# ------------------------------------------------------------------ output + masking


def test_written_and_masked(offline: AccountSession, tmp_path: Path) -> None:
    profile = f"arn:aws:iam::{ACCT}:instance-profile/web-profile"
    iid = "i-0aaaaaaaaaaaaaaa0"
    cache = CollectorCache()
    ec2 = cache.get(Ec2Collector, offline, REGION)
    ec2.memo(
        "instances",
        lambda: [instance(iid, "zebra-portal", tokens="optional", profile=profile)],
    )
    ec2.memo("security_groups", lambda: [ssh_open_group()])
    run = make_run(
        outcome(
            "EC2-04",
            res(
                "ec2-instance",
                iid,
                name="zebra-portal",
                arn=f"arn:aws:ec2:{REGION}:{ACCT}:instance/{iid}",
            ),
        )
    )
    with_iam(cache, offline, run, roles=[admin_role("quokka-admin", profile)])
    exposure.exposure_inventory(run, ctx(cache))
    ap.attack_paths(run, ctx(cache))
    run_dir = write_run(run, tmp_path / "out", timestamp="20260101T000000Z")

    doc = json.loads((run_dir / "attack_paths.json").read_text())
    assert doc["resources"] and doc["resources"][0]["steps"]
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["attack_paths"]["total"] == len(doc["resources"])
    with (run_dir / "attack_paths.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(doc["resources"])
    assert {"rule", "severity", "title", "narrative", "includes_accepted_risk"} <= set(rows[0])
    assert {"undetected", "detection_unknown", "attack_catalog_ids_text"} <= set(rows[0])
    assert rows[0]["attack_catalog_ids_text"] == doc["resources"][0]["attack_catalog_ids_text"]
    assert "steps" not in rows[0] and "detection" not in rows[0]  # nested: JSON only
    assert summary["attack_paths"]["undetected"] == doc["undetected"]

    # Names inside steps are collected from attack_paths.json on its own (D-082).
    assert {"zebra-portal", "quokka-admin"} <= set(collect([doc]).names)

    result = mask_run(run_dir, tmp_path / "masked", tmp_path / "vault" / "map.json")
    assert result.problems == []
    for name in ("attack_paths.json", "attack_paths.csv"):
        text = (result.masked_dir / name).read_text()
        for real in ("zebra-portal", "quokka-admin", ACCT, iid, "203.0.113.10"):
            assert real not in text, (name, real)
        assert "IMDSv1" in text and "administrator access" in text
    masked = json.loads((result.masked_dir / "attack_paths.json").read_text())
    path = masked["resources"][0]
    assert path["rule"] == "ec2_imdsv1_privileged_role"
    # The narrative names the same (tokenised) instance and role as the steps.
    assert path["steps"][0]["resource_name"] in path["narrative"]
    assert path["steps"][2]["resource_name"] in path["narrative"]


def test_mask_collects_step_names_without_arns() -> None:
    """A name that appears only in a step (no ARN to derive it from) is still masked."""
    step = ap.make_step(
        "weakness",
        {
            "resource_type": "ebs-snapshot",
            "resource_name": "nightly-backup",
            "resource_id": "snap-0123456789abcdef0",
            "account_id": ACCT,
            "region": REGION,
        },
        "Snapshot is public; NOT encrypted.",
    )
    doc = {
        "resources": [
            {
                "resource_type": "ec2-ami",
                "resource_name": "golden",
                "resource_id": "ami-0123456789abcdef0",
                "narrative": "Public image golden is built from nightly-backup.",
                "steps": [step],
            }
        ]
    }
    assert "nightly-backup" in collect([doc]).names
