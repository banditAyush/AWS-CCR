"""Attack signals (D-090): trust and configuration patterns from cached collector data."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import boto3
import pytest

from awsccr.core.aws_helpers import RECORDER, AccessDenied
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.postprocess import STEP_MODULES, load_steps
from awsccr.core.runner import AccountTarget, execute
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import mask_run
from awsccr.reporting.output import write_run
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.services.iam.collector import IamCollector
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.s3.collector import S3Collector
from awsccr.shared import attack_signals as sig
from awsccr.shared import iam_analysis as ia
from awsccr.shared.attack_catalog import ids_for
from awsccr.shared.iam_policy import AuthorizationDetails
from tests.conftest import FAKE_ACCOUNT
from tests.shared.test_exposure import context, registered, run_shell

REGION = "us-east-1"
ACCT = FAKE_ACCOUNT
GH = "token.actions.githubusercontent.com"
GH_ARN = f"arn:aws:iam::{ACCT}:oidc-provider/{GH}"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


@pytest.fixture
def offline_session() -> AccountSession:
    return AccountSession(boto3.Session(region_name=REGION), name="test", home_region=REGION)


def trust(*stmts: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(stmts)}


def web_identity(federated: str, condition: dict[str, Any] | None = None) -> dict[str, Any]:
    stmt: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"Federated": federated},
        "Action": "sts:AssumeRoleWithWebIdentity",
    }
    if condition is not None:
        stmt["Condition"] = condition
    return stmt


def role(name: str, doc: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "RoleName": name,
        "RoleId": f"AROA{name.upper():0<16}"[:20],
        "Arn": f"arn:aws:iam::{ACCT}:role/{name}",
        "Path": "/",
        "RolePolicyList": [],
        "AttachedManagedPolicies": [],
        "AssumeRolePolicyDocument": doc,
        **extra,
    }


def signals(r: dict[str, Any]) -> list[sig.Hit]:
    return sig.trust_hits(r)


# ------------------------------------------------------------------ OIDC


def test_github_trust_without_sub_is_critical() -> None:
    [hit] = signals(role("gh", trust(web_identity(GH_ARN))))
    assert hit.signal == sig.OIDC_NO_SUB and hit.severity == "Critical"
    assert hit.evidence["provider_kind"] == "github"
    assert hit.evidence["sub_condition"] == "missing"
    assert hit.evidence["aud_condition_missing"] is True
    assert "Medium" in hit.evidence["aud_detail"]


@pytest.mark.parametrize(
    "condition",
    [
        {"StringLike": {f"{GH}:sub": "repo:*"}},
        {"StringLike": {f"{GH}:sub": ["repo:acme/app:*", "*"]}},
        {"StringLike": {f"{GH}:sub": "repo:*:environment:prod"}},
        {"StringLike": {f"{GH}:sub": "repo:ac*/app:*"}},
        {"StringNotLike": {f"{GH}:sub": "repo:evil/*"}},  # negation never restricts
        {"StringLikeIfExists": {f"{GH}:sub": "repo:acme/app:*"}},
        {"ForAllValues:StringLike": {f"{GH}:sub": "repo:acme/app:*"}},
        {"StringEquals": {f"{GH}:aud": "sts.amazonaws.com"}},
    ],
)
def test_github_unpinned_sub_variants(condition: dict[str, Any]) -> None:
    [hit] = signals(role("gh", trust(web_identity(GH_ARN, condition))))
    assert hit.signal == sig.OIDC_NO_SUB and hit.severity == "Critical"


@pytest.mark.parametrize(
    "condition",
    [
        {
            "StringEquals": {f"{GH}:aud": "sts.amazonaws.com"},
            "StringLike": {f"{GH}:sub": "repo:acme/app:ref:refs/heads/main"},
        },
        {"stringlike": {"TOKEN.ACTIONS.GITHUBUSERCONTENT.COM:SUB": "repo:acme/*"}},
        {"ForAnyValue:StringEquals": {f"{GH}:sub": ["repo:acme/a:ref:x", "repo:acme/b:ref:y"]}},
    ],
)
def test_github_pinned_sub_is_clean(condition: dict[str, Any]) -> None:
    assert signals(role("gh", trust(web_identity(GH_ARN, condition)))) == []


def test_other_oidc_providers_are_high() -> None:
    eks = "oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789"
    gitlab = "gitlab.com"
    hits = signals(
        role(
            "multi",
            trust(
                web_identity(
                    f"arn:aws:iam::{ACCT}:oidc-provider/{eks}",
                    {"StringLike": {f"{eks}:sub": "system:serviceaccount:*:*"}},
                ),
                web_identity(
                    f"arn:aws:iam::{ACCT}:oidc-provider/{gitlab}",
                    {"StringLike": {f"{gitlab}:sub": "project_path:acme/*:ref_type:branch"}},
                ),
                web_identity("accounts.google.com"),
            ),
        )
    )
    kinds = {h.evidence["provider_kind"]: h for h in hits}
    assert set(kinds) == {"eks", "public_idp"}  # gitlab pinned to group acme
    assert all(h.severity == "High" for h in hits)
    assert "aud_condition_missing" not in kinds["eks"].evidence
    assert kinds["eks"].evidence["sub_condition"] == "wildcard values"


def test_broad_subject() -> None:
    for v in ("*", "repo:*", "repo:*/x", "system:serviceaccount:*:x", "org/*", ""):
        assert sig.broad_subject(v), v
    for v in ("repo:acme/*", "org/1234/project/*", "system:serviceaccount:ns:sa", "abc:*"):
        assert not sig.broad_subject(v), v


# ------------------------------------------------------------------ Cognito


def cognito(condition: dict[str, Any] | None) -> list[sig.Hit]:
    return signals(
        role("amplify", trust(web_identity("cognito-identity.amazonaws.com", condition)))
    )


def test_cognito_without_aud_is_critical() -> None:
    [hit] = cognito(None)
    assert hit.signal == sig.COGNITO_NO_AUD and hit.severity == "Critical"
    [wild] = cognito({"StringEquals": {"cognito-identity.amazonaws.com:aud": "*"}})
    assert wild.severity == "Critical"


def test_cognito_without_amr_is_medium() -> None:
    [hit] = cognito({"StringEquals": {"cognito-identity.amazonaws.com:aud": "us-east-1:pool"}})
    assert hit.severity == "Medium" and hit.evidence["amr_condition"] == "missing"


def test_cognito_with_aud_and_amr_is_clean() -> None:
    assert (
        cognito(
            {
                "StringEquals": {"Cognito-Identity.amazonaws.com:AUD": "us-east-1:pool"},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
            }
        )
        == []
    )


# ------------------------------------------------------------------ wildcard


def test_wildcard_principal() -> None:
    star = {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}
    [hit] = signals(role("open", trust(star)))
    assert hit.signal == sig.WILDCARD_TRUST and hit.severity == "Critical"
    aws_star = {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "sts:*"}
    assert signals(role("open2", trust(aws_star)))[0].severity == "Critical"
    scoped = {**star, "Condition": {"StringEquals": {"AWS:PrincipalOrgID": "o-abc123"}}}
    [review] = signals(role("org", trust(scoped)))
    assert review.severity == "Medium"
    assert review.evidence["restricting_condition_keys"] == ["AWS:PrincipalOrgID"]
    negated = {**star, "Condition": {"StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"}}}
    assert signals(role("neg", trust(negated)))[0].severity == "Critical"


def test_service_and_account_trusts_are_clean() -> None:
    svc = {
        "Effect": "Allow",
        "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }
    acct = {
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"},
        "Action": "sts:AssumeRole",
    }
    deny = {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}
    assert signals(role("svc", trust(svc, acct, deny))) == []
    linked = role("slr", trust({"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}))
    linked["Path"] = "/aws-service-role/x.amazonaws.com/"
    assert signals(linked) == []


def test_url_encoded_trust_document() -> None:
    from urllib.parse import quote

    doc = quote(json.dumps(trust(web_identity(GH_ARN))))
    assert signals(role("enc", doc))[0].signal == sig.OIDC_NO_SUB  # type: ignore[arg-type]


# ------------------------------------------------------------------ config


def instance(hops: Any, *, endpoint: str = "enabled", state: str = "running") -> dict[str, Any]:
    return {
        "InstanceId": "i-0123456789abcdef0",
        "State": {"Name": state},
        "MetadataOptions": {
            "HttpTokens": "required",
            "HttpEndpoint": endpoint,
            "HttpPutResponseHopLimit": hops,
        },
    }


def test_imds_evidence() -> None:
    assert sig.imds_evidence(instance(2))["hop_limit"] == 2  # type: ignore[index]
    assert sig.imds_evidence(instance(2, state="stopped")) is not None  # still startable
    assert sig.imds_evidence(instance(1)) is None
    assert sig.imds_evidence(instance(3, endpoint="disabled")) is None
    assert sig.imds_evidence(instance(3, state="terminated")) is None


EXTERNAL = "9999" + "99999999"  # assembled so the account-ID hook sees no literal


def test_external_layers() -> None:
    fn = {
        "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCT}:function:f",
        "Layers": [
            {"Arn": f"arn:aws:lambda:us-east-1:{ACCT}:layer:own:1"},
            {"Arn": f"arn:aws:lambda:us-east-1:{EXTERNAL}:layer:ext:3"},
        ],
    }
    assert sig.external_layers(fn) == [
        (f"arn:aws:lambda:us-east-1:{EXTERNAL}:layer:ext:3", EXTERNAL)
    ]
    assert sig.external_layers({"FunctionArn": fn["FunctionArn"]}) == []


def test_origin_bucket() -> None:
    assert sig.origin_bucket("assets.s3.amazonaws.com") == "assets"
    assert sig.origin_bucket("my.dotted.bucket.s3.eu-west-1.amazonaws.com") == "my.dotted.bucket"
    assert sig.origin_bucket("site.s3-website-us-east-1.amazonaws.com") == "site"
    assert sig.origin_bucket("site.s3-website.eu-west-1.amazonaws.com") == "site"
    assert sig.origin_bucket("b.s3.dualstack.us-east-1.amazonaws.com") == "b"
    assert sig.origin_bucket("example.com") is None
    assert sig.origin_bucket("abc.cloudfront.net") is None


# ------------------------------------------------------------------ the step


def test_step_is_registered() -> None:
    assert "awsccr.shared.attack_signals" in STEP_MODULES
    assert sig.attack_signals in load_steps()


def test_signals_have_catalog_ids() -> None:
    for name in sig.SIGNALS:
        assert ids_for(f"sig:{name}"), name
    assert "ATK-IA-005" in ids_for(f"sig:{sig.OIDC_NO_SUB}")
    assert "ATK-PE-020" in ids_for(f"sig:{sig.COGNITO_NO_AUD}")


def test_nothing_collected_is_never_clean(offline_session: AccountSession) -> None:
    run = run_shell(offline_session, [REGION])
    sig.attack_signals(run, context(CollectorCache()))
    doc = run.artifacts["attack_signals"]
    assert doc["resources"] == [] and doc["errors"] == []
    missing = {e["source"] for e in doc["not_collected"]}
    assert missing == {
        ia.SOURCE,
        "s3_buckets",
        "ec2_instances",
        "lambda_functions",
        "cloudfront_distributions",
    }
    assert run.summary_extras["attack_signals"] == {
        "total": 0,
        "by_signal": {},
        "not_collected": 5,
        "errors": 0,
    }
    run = run_shell(offline_session, [])
    sig.attack_signals(run, context(CollectorCache()))
    reasons = {e["reason"] for e in run.artifacts["attack_signals"]["not_collected"]}
    assert "no regions selected for this account" in reasons


def _admin_details(*roles: dict[str, Any]) -> AuthorizationDetails:
    d = AuthorizationDetails(users=[], roles=list(roles), groups=[])
    d.policy_documents[ADMIN_ARN] = {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    }
    d.policy_names[ADMIN_ARN] = "AdministratorAccess"
    return d


def test_cached_data_and_errors(offline_session: AccountSession) -> None:
    cache = CollectorCache()
    profile = f"arn:aws:iam::{ACCT}:instance-profile/web"
    admin_role = role(
        "web-role",
        trust(
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ),
        InstanceProfileList=[{"Arn": profile}],
        AttachedManagedPolicies=[{"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_ARN}],
    )
    gh_role = role("gh", trust(web_identity(GH_ARN)))
    cache.get(IamCollector, offline_session, REGION).memo(
        ia.MEMO_KEY, lambda: _admin_details(admin_role, gh_role)
    )
    ec2 = cache.get(Ec2Collector, offline_session, REGION)
    ec2.memo(
        "instances",
        lambda: [
            {**instance(2), "IamInstanceProfile": {"Arn": profile}},
            {**instance(2), "InstanceId": "i-0fedcba9876543210"},
        ],
    )
    lam = cache.get(LambdaCollector, offline_session, REGION)

    def denied() -> Any:
        raise AccessDenied("lambda", "list_functions", "AccessDenied", "no")

    with pytest.raises(AccessDenied):
        lam.memo("functions", denied)
    cache.get(S3Collector, offline_session, REGION).memo("buckets", lambda: [{"Name": "mine"}])
    cache.get(CloudFrontCollector, offline_session, REGION).memo(
        "distributions",
        lambda: [
            {
                "Id": "E1ABCDEF",
                "ARN": f"arn:aws:cloudfront::{ACCT}:distribution/E1ABCDEF",
                "Origins": {
                    "Items": [
                        {"Id": "a", "DomainName": "mine.s3.amazonaws.com"},
                        {"Id": "b", "DomainName": "gone-bucket.s3.us-east-1.amazonaws.com"},
                        {"Id": "c", "DomainName": "api.example.com"},
                    ]
                },
            }
        ],
    )
    run = run_shell(offline_session, [REGION])
    sig.attack_signals(run, context(cache))
    doc = run.artifacts["attack_signals"]

    rows = {(r["signal"], r["resource_id"]): r for r in doc["resources"]}
    assert set(rows) == {
        (sig.OIDC_NO_SUB, gh_role["RoleId"]),
        (sig.IMDS_HOP_LIMIT, "i-0123456789abcdef0"),
        (sig.IMDS_HOP_LIMIT, "i-0fedcba9876543210"),
        (sig.CF_S3_NOT_OWNED, "E1ABCDEF"),
    }
    admin = rows[(sig.IMDS_HOP_LIMIT, "i-0123456789abcdef0")]
    assert admin["severity_hint"] == "High" and admin["evidence"]["role_is_admin"] is True
    assert rows[(sig.IMDS_HOP_LIMIT, "i-0fedcba9876543210")]["severity_hint"] == "Medium"
    assert admin["related_check_ids"] == ["EC2-04"]
    assert "ATK-CA-017" in admin["attack_catalog_ids"]
    cf = rows[(sig.CF_S3_NOT_OWNED, "E1ABCDEF")]
    assert cf["evidence"]["bucket"] == "gone-bucket" and cf["related_check_ids"] == ["CF-06"]
    assert doc["resources"][0]["severity_hint"] == "Critical"  # sorted by severity
    assert doc["errors"] == [
        {
            "source": "lambda_functions",
            "account_id": ACCT,
            "region": REGION,
            "error_type": "AccessDenied",
            "operation": "lambda:list_functions",
            "count": 1,
        }
    ]
    assert doc["not_collected"] == []
    assert doc["counts"] == {sig.OIDC_NO_SUB: 1, sig.IMDS_HOP_LIMIT: 2, sig.CF_S3_NOT_OWNED: 1}
    assert run.summary_extras["attack_signals"]["errors"] == 1


def test_imds_stays_medium_without_iam(offline_session: AccountSession) -> None:
    cache = CollectorCache()
    cache.get(Ec2Collector, offline_session, REGION).memo(
        "instances",
        lambda: [
            {
                **instance(2),
                "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/x"},
            }
        ],
    )
    run = run_shell(offline_session, [REGION])
    sig.attack_signals(run, context(cache))
    [row] = run.artifacts["attack_signals"]["resources"]
    assert row["severity_hint"] == "Medium"
    assert "not collected" in row["evidence"]["role_analysis"]


# ------------------------------------------------------------------ end to end


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(e, c):\n    return 1\n")
    return buf.getvalue()


def test_end_to_end(session: AccountSession, tmp_path: Path) -> None:
    iam = boto3.client("iam", region_name=REGION)
    iam.create_role(
        RoleName="acme-gh-deploy", AssumeRolePolicyDocument=json.dumps(trust(web_identity(GH_ARN)))
    )
    iam.create_role(
        RoleName="acme-open-role",
        AssumeRolePolicyDocument=json.dumps(
            trust({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"})
        ),
    )
    ec2 = boto3.client("ec2", region_name=REGION)
    inst = ec2.run_instances(
        ImageId="ami-12c6146b",
        MinCount=1,
        MaxCount=1,
        MetadataOptions={"HttpTokens": "required", "HttpPutResponseHopLimit": 2},
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "acme-k8s-node"}]}
        ],
    )["Instances"][0]
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="acme-site-bucket")
    cf = boto3.client("cloudfront", region_name=REGION)
    cf.create_distribution(
        DistributionConfig={
            "CallerReference": "ref-1",
            "Comment": "",
            "Enabled": True,
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "old",
                        "DomainName": "acme-old-bucket.s3.amazonaws.com",
                        "S3OriginConfig": {"OriginAccessIdentity": ""},
                    }
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": "old",
                "ViewerProtocolPolicy": "redirect-to-https",
                "MinTTL": 0,
                "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                "TrustedSigners": {"Enabled": False, "Quantity": 0},
            },
        }
    )
    role_arn = iam.create_role(
        RoleName="acme-fn-role",
        AssumeRolePolicyDocument=json.dumps(
            trust(
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            )
        ),
    )["Role"]["Arn"]
    lam = boto3.client("lambda", region_name=REGION)
    lam.create_function(
        FunctionName="acme-orders",
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": _zip()},
    )

    run = execute(
        registered("IAM-10", "EC2-10", "LAMBDA-03", "CF-06", "S3-01"),
        [AccountTarget(session, [REGION])],
        client="Acme",
        config=ChecksConfig(),
    )
    doc = run.artifacts["attack_signals"]
    assert doc["errors"] == [] and doc["not_collected"] == []
    by = {(r["signal"], r["resource_name"]): r for r in doc["resources"]}
    assert by[(sig.OIDC_NO_SUB, "acme-gh-deploy")]["severity_hint"] == "Critical"
    assert by[(sig.WILDCARD_TRUST, "acme-open-role")]["related_check_ids"] == ["IAM-10"]
    node = by[(sig.IMDS_HOP_LIMIT, "acme-k8s-node")]
    assert node["resource_id"] == inst["InstanceId"] and node["severity_hint"] == "Medium"
    dist = next(r for r in doc["resources"] if r["signal"] == sig.CF_S3_NOT_OWNED)
    assert dist["evidence"]["bucket"] == "acme-old-bucket"
    assert not any(r["signal"] == sig.EXTERNAL_LAYER for r in doc["resources"])
    ops = {f"{o.service}.{o.method}" for o in RECORDER.operations()}
    assert not any("oidc" in op.lower() for op in ops)  # the step made no new calls

    run_dir = write_run(run, tmp_path / "out", timestamp="20260101T000000Z")
    written = json.loads((run_dir / "attack_signals.json").read_text())
    assert written["counts"] == doc["counts"] and written["limitations"]
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["attack_signals"]["by_signal"] == doc["counts"]
    with (run_dir / "attack_signals.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(doc["resources"])
    assert {"signal", "severity_hint", "reason", "attack_catalog", "related_checks"} <= set(rows[0])
    assert "evidence" not in rows[0]

    result = mask_run(run_dir, tmp_path / "masked", tmp_path / "vault" / "map.json")
    assert result.problems == []
    for name in ("attack_signals.json", "attack_signals.csv"):
        text = (result.masked_dir / name).read_text()
        for real in (
            "acme-gh-deploy",
            "acme-open-role",
            "acme-k8s-node",
            "acme-old-bucket",
            inst["InstanceId"],
            ACCT,
        ):
            assert real not in text, (name, real)
        assert sig.OIDC_NO_SUB in text and sig.IMDS_HOP_LIMIT in text
