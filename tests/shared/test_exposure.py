"""Internet exposure inventory (D-079): built from cached collector data only."""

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
from awsccr.core.catalog import default_catalog
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.postprocess import STEP_MODULES, PostContext, PostOptions
from awsccr.core.registry import RegisteredCheck, discover
from awsccr.core.runner import AccountTarget, RunInfo, RunResult, execute
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import mask_run
from awsccr.reporting.output import write_run
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.shared import exposure
from tests.conftest import FAKE_ACCOUNT

REGION = "us-east-1"


def registered(*ids: str) -> list[RegisteredCheck]:
    found = [c for c in discover(default_catalog()) if c.entry.check_id in ids]
    assert {c.entry.check_id for c in found} == set(ids)
    return found


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(e, c):\n    return 1\n")
    return buf.getvalue()


def build_exposed_account() -> dict[str, str]:
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc["VpcId"]]}])
    subnet_ids = [s["SubnetId"] for s in subnets["Subnets"]][:2]
    sg = ec2.create_security_group(
        GroupName="web-open", Description="open ssh", VpcId=vpc["VpcId"]
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    inst = ec2.run_instances(
        ImageId="ami-12c6146b",
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[
            {
                "DeviceIndex": 0,
                "SubnetId": subnet_ids[0],
                "Groups": [sg],
                "AssociatePublicIpAddress": True,
            }
        ],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "bastion-host"}]}
        ],
    )["Instances"][0]

    elb = boto3.client("elbv2", region_name=REGION)
    elb.create_load_balancer(
        Name="shop-frontend", Subnets=subnet_ids, SecurityGroups=[sg], Scheme="internet-facing"
    )

    iam = boto3.client("iam", region_name=REGION)
    role = iam.create_role(
        RoleName="fn-role",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )["Role"]["Arn"]
    lam = boto3.client("lambda", region_name=REGION)
    lam.create_function(
        FunctionName="orders-api",
        Runtime="python3.12",
        Role=role,
        Handler="index.handler",
        Code={"ZipFile": _zip()},
    )
    url = lam.create_function_url_config(FunctionName="orders-api", AuthType="NONE")

    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="acme-public-assets")
    s3.put_bucket_ownership_controls(
        Bucket="acme-public-assets",
        OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerPreferred"}]},
    )
    s3.put_bucket_acl(Bucket="acme-public-assets", ACL="public-read")

    rds = boto3.client("rds", region_name=REGION)
    rds.create_db_instance(
        DBInstanceIdentifier="customers-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin1",
        MasterUserPassword="not-a-real-pass-1",  # pragma: allowlist secret
        AllocatedStorage=20,
        PubliclyAccessible=True,
        VpcSecurityGroupIds=[sg],
    )
    return {"instance": inst["InstanceId"], "url": url["FunctionUrl"]}


def test_step_is_registered() -> None:
    assert "awsccr.shared.exposure" in STEP_MODULES


def test_end_to_end_exposure(
    session: AccountSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = build_exposed_account()

    # moto lacks ListFunctionUrlConfigs; serve it through the memo like the real method.
    def url_configs(self: LambdaCollector, name: str) -> list[dict[str, Any]]:
        def fetch() -> list[dict[str, Any]]:
            cfg = self.call("get_function_url_config", FunctionName=name)
            return [{"FunctionUrl": cfg["FunctionUrl"], "AuthType": cfg["AuthType"]}]

        return self.memo(("urls", name), fetch)

    monkeypatch.setattr(LambdaCollector, "url_configs", url_configs)
    checks = registered("EC2-10", "EC2-08", "ELB-02", "LAMBDA-01", "S3-01", "RDS-01")
    run = execute(checks, [AccountTarget(session, [REGION])], client="Acme", config=ChecksConfig())
    doc = run.artifacts["exposure"]
    by_type = {r["exposure_type"]: r for r in doc["resources"]}
    # moto marks auto-assigned public IPs as account-owned, so they read as Elastic IPs.
    assert {"public_ip", "elastic_ip"} & set(by_type)
    assert set(by_type) >= {
        "internet_facing_lb",
        "lambda_url",
        "public_bucket",
        "public_db",
    }

    inst = next(r for r in doc["resources"] if r["resource_id"] == ids["instance"])
    assert inst["resource_name"] == "bastion-host"
    assert inst["account_id"] == FAKE_ACCOUNT
    assert "tcp/22 from 0.0.0.0/0" in inst["open_ports"]
    assert {"EC2-08", "EC2-09"} <= set(inst["related_check_ids"])

    assert by_type["internet_facing_lb"]["resource_name"] == "shop-frontend"
    assert by_type["internet_facing_lb"]["open_ports"] == ["tcp/22 from 0.0.0.0/0"]
    assert by_type["lambda_url"]["auth"] == "NONE"
    assert by_type["lambda_url"]["endpoint"] == ids["url"]
    assert by_type["public_bucket"]["resource_name"] == "acme-public-assets"
    assert "AllUsers" in by_type["public_bucket"]["notes"]
    assert by_type["public_db"]["resource_name"] == "customers-db"
    assert "RDS-01" in by_type["public_db"]["related_check_ids"]

    # Sources no selected check fetched are listed, never dropped.
    missing = {n["source"] for n in doc["not_collected"]}
    assert {"ec2_addresses", "cloudfront_distributions", "eks_cluster_names"} <= missing
    assert doc["errors"] == []
    assert run.summary_extras["exposure"]["total"] == len(doc["resources"])
    assert run.summary_extras["exposure"]["not_collected"] == len(doc["not_collected"])

    # The step itself made no AWS call: every recorded operation belongs to a check.
    ops = {f"{o.service}.{o.method}" for o in RECORDER.operations()}
    assert "ec2.describe_addresses" not in ops

    run_dir = write_run(run, tmp_path / "out", timestamp="20260101T000000Z")
    written = json.loads((run_dir / "exposure.json").read_text())
    assert written["counts"] == doc["counts"]
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["exposure"]["by_type"] == doc["counts"]
    with (run_dir / "exposure.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(doc["resources"])
    assert {"exposure_type", "endpoint", "open_ports_text", "auth", "related_checks"} <= set(
        rows[0]
    )

    # Masking tokenises names, DNS endpoints, URLs and IPs in exposure.json/csv.
    result = mask_run(run_dir, tmp_path / "masked", tmp_path / "vault" / "map.json")
    assert result.problems == []
    for name in ("exposure.json", "exposure.csv"):
        text = (result.masked_dir / name).read_text()
        for real in (
            "bastion-host",
            "shop-frontend",
            "orders-api",
            "acme-public-assets",
            "customers-db",
            FAKE_ACCOUNT,
            ids["instance"],
            ids["url"].split("//")[1].split(".")[0],
            inst["endpoint"],
            by_type["internet_facing_lb"]["endpoint"],
        ):
            assert real not in text, (name, real)
        assert "public_bucket" in text and "tcp/22" in text


# ------------------------------------------------------------ fixture-based


def run_shell(session: AccountSession, regions: list[str]) -> RunResult:
    info = RunInfo(
        client="Acme",
        accounts=[{"name": session.name, "account_id": FAKE_ACCOUNT, "regions": regions}],
        regions=regions,
        global_home_region=REGION,
        started_at="2026-01-01T00:00:00Z",
        disabled_checks=[],
        provenance={},
    )
    return RunResult(info=info, outcomes=[])


def context(cache: CollectorCache) -> PostContext:
    return PostContext(cache, ChecksConfig(), PostOptions())


@pytest.fixture
def offline_session() -> AccountSession:
    return AccountSession(boto3.Session(region_name=REGION), name="test", home_region=REGION)


def sources(doc: dict[str, Any], key: str) -> set[str]:
    return {e["source"] for e in doc[key]}


def test_nothing_collected_is_never_clean(offline_session: AccountSession) -> None:
    """A run where only IAM checks ran: every source is listed as not collected."""
    run = run_shell(offline_session, [REGION])
    exposure.exposure_inventory(run, context(CollectorCache()))
    doc = run.artifacts["exposure"]
    assert doc["resources"] == [] and doc["errors"] == []
    missing = sources(doc, "not_collected")
    assert "ec2_security_groups" in missing and "s3_buckets" in missing
    assert "cloudfront_distributions" in missing and "elbv2_load_balancers" in missing
    # One entry per top-level source (sub-sources need their parent list first).
    assert len(missing) == 1 + len(exposure.REGIONAL_SOURCES) + len(exposure.GLOBAL_SOURCES) + 1
    assert all(e["reason"] == exposure.NOT_USED for e in doc["not_collected"])
    assert run.summary_extras["exposure"] == {
        "total": 0,
        "by_type": {},
        "not_collected": len(doc["not_collected"]),
        "errors": 0,
    }


def test_no_regions_is_reported(offline_session: AccountSession) -> None:
    run = run_shell(offline_session, [])
    exposure.exposure_inventory(run, context(CollectorCache()))
    reasons = {e["reason"] for e in run.artifacts["exposure"]["not_collected"]}
    assert exposure.NO_REGIONS in reasons


def test_errors_and_partial_detail(offline_session: AccountSession) -> None:
    cache = CollectorCache()
    ec2 = cache.get(Ec2Collector, offline_session, REGION)
    denied = AccessDenied("ec2", "describe_instances", "AccessDenied", "no")

    def fail() -> Any:
        raise denied

    with pytest.raises(AccessDenied):
        ec2.memo("instances", fail)
    ec2.memo("security_groups", lambda: [])
    lam = cache.get(LambdaCollector, offline_session, REGION)
    lam.memo(
        "functions",
        lambda: [
            {
                "FunctionName": "a",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:a",
            },
            {
                "FunctionName": "b",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:b",
            },
        ],
    )
    lam.memo(
        ("urls", "a"),
        lambda: [
            {"FunctionUrl": "https://abc.lambda-url.us-east-1.on.aws/", "AuthType": "AWS_IAM"}
        ],
    )
    run = run_shell(offline_session, [REGION])
    exposure.exposure_inventory(run, context(cache))
    doc = run.artifacts["exposure"]

    assert doc["errors"] == [
        {
            "source": "ec2_instances",
            "account_id": FAKE_ACCOUNT,
            "region": REGION,
            "error_type": "AccessDenied",
            "operation": "ec2:describe_instances",
            "count": 1,
        }
    ]
    [url] = doc["resources"]
    assert url["auth"] == "AWS_IAM" and url["exposure_type"] == "lambda_url"
    detail = [e for e in doc["not_collected"] if e["source"] == "lambda_url_configs"]
    assert detail == [
        {
            "source": "lambda_url_configs",
            "account_id": FAKE_ACCOUNT,
            "region": REGION,
            "reason": exposure.DETAIL_NOT_FETCHED,
            "count": 1,
        }
    ]
    # Collector exists but a memo was never fetched.
    nf = {e["source"]: e["reason"] for e in doc["not_collected"]}
    assert nf["ec2_network_interfaces"] == exposure.NOT_FETCHED
    assert "ec2_security_groups" not in nf
    assert run.summary_extras["exposure"]["errors"] == 1


def test_open_ports_unknown_without_security_groups(offline_session: AccountSession) -> None:
    cache = CollectorCache()
    ec2 = cache.get(Ec2Collector, offline_session, REGION)
    ec2.memo(
        "instances",
        lambda: [
            {
                "InstanceId": "i-0123456789abcdef0",
                "State": {"Name": "running"},
                "PublicIpAddress": "203.0.113.10",
                "SecurityGroups": [{"GroupId": "sg-0123456789abcdef0"}],
                "NetworkInterfaces": [
                    {"Association": {"PublicIp": "203.0.113.10", "IpOwnerId": FAKE_ACCOUNT}}
                ],
            }
        ],
    )
    run = run_shell(offline_session, [REGION])
    exposure.exposure_inventory(run, context(cache))
    [inst] = run.artifacts["exposure"]["resources"]
    assert inst["exposure_type"] == "elastic_ip"
    assert inst["open_ports"] == [] and inst["open_ports_text"] == "unknown"
    assert "security groups not collected" in inst["notes"]
