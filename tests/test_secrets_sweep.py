"""Manual secrets sweep (D-105): raw extract, quarantined, errors never read as clean."""

from __future__ import annotations

import io
import json
import stat
import zipfile
from pathlib import Path
from typing import Any

import boto3
import pytest

from awsccr import engagement, secrets_sweep
from awsccr.agents.render import GUARD, settings
from awsccr.core.session import AccountSession
from awsccr.services.cfn.collector import CloudFormationCollector
from awsccr.services.lambda_.collector import LambdaCollector
from tests.helpers import deny

REGION = "us-east-1"
LAMBDA_SECRET = "hunter2-sweep-test-not-real"  # pragma: allowlist secret
DEFAULT_SECRET = "default-sweep-test-not-real"  # pragma: allowlist secret
PARAM_SECRET = "param-sweep-test-not-real"  # pragma: allowlist secret
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
         "Action": "sts:AssumeRole"}
    ],
}  # fmt: skip
JSON_TEMPLATE = {
    "Parameters": {
        "DbPassword": {"Type": "String", "Default": DEFAULT_SECRET},
        "Size": {"Type": "Number", "Default": 3},
        "NoDefault": {"Type": "String"},
    },
    "Resources": {"T": {"Type": "AWS::SNS::Topic"}},
    "Outputs": {"Plain": {"Value": "output-value"}},
}
YAML_TEMPLATE = """\
Parameters:
  ApiKey:
    Type: String
    Default: yaml-default-not-real
Resources:
  T:
    Type: AWS::SNS::Topic
    Properties:
      TopicName: !Sub "${AWS::StackName}-t"
"""


@pytest.fixture
def eng(tmp_path: Path) -> engagement.Engagement:
    return engagement.create(tmp_path / "acme", "Acme Corp")


def make_function(name: str, env: dict[str, str] | None = None) -> None:
    iam = boto3.client("iam", region_name=REGION)
    try:
        arn = iam.get_role(RoleName="fn-role")["Role"]["Arn"]
    except iam.exceptions.NoSuchEntityException:
        arn = iam.create_role(RoleName="fn-role", AssumeRolePolicyDocument=json.dumps(TRUST))[
            "Role"
        ]["Arn"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("f.py", "def h(e, c):\n    return 1\n")
    kw: dict[str, Any] = {"Environment": {"Variables": env}} if env else {}
    boto3.client("lambda", region_name=REGION).create_function(
        FunctionName=name, Runtime="python3.12", Role=arn, Handler="f.h",
        Code={"ZipFile": buf.getvalue()}, **kw,
    )  # fmt: skip


def make_stacks() -> None:
    cfn = boto3.client("cloudformation", region_name=REGION)
    cfn.create_stack(
        StackName="app-json",
        TemplateBody=json.dumps(JSON_TEMPLATE),
        Parameters=[
            {"ParameterKey": "DbPassword", "ParameterValue": PARAM_SECRET},
            # CloudFormation refuses a stack that leaves a no-default parameter unset.
            {"ParameterKey": "NoDefault", "ParameterValue": "given-at-create"},
        ],
    )
    cfn.create_stack(StackName="app-yaml", TemplateBody=YAML_TEMPLATE)


def rows(folder: Path) -> list[list[str]]:
    lines = (folder / secrets_sweep.EXTRACT_TSV).read_text(encoding="utf-8").splitlines()
    assert lines[0].split("\t") == list(secrets_sweep.TSV_HEADER)
    return [line.split("\t") for line in lines[1:]]


def test_extracts_lambda_env_and_cfn(eng: engagement.Engagement, session: AccountSession) -> None:
    make_function("with-env", {"DB_PASSWORD": LAMBDA_SECRET, "MULTI": "a\tb\nc\\d"})
    make_function("no-env")
    make_stacks()

    result = secrets_sweep.run_sweep(eng, session, [REGION])
    folder = result.folder
    m = result.manifest
    assert folder.parent == eng.root / "secrets"
    assert m["status"] == "OK" and m["errors"] == [] and m["regions"] == [REGION]

    by_loc = {(r[2].rsplit(":", 1)[-1] if r[0] == "lambda" else r[2], r[3]): r[4]
              for r in rows(folder)}  # fmt: skip
    assert by_loc[("with-env", "Environment.Variables.DB_PASSWORD")] == LAMBDA_SECRET
    # One value per line: tab, newline and backslash are escaped.
    assert by_loc[("with-env", "Environment.Variables.MULTI")] == "a\\tb\\nc\\\\d"
    cfn_vals = {loc: v for (_, loc), v in by_loc.items() if loc.startswith(("Param", "Out", "Tem"))}
    assert cfn_vals["Parameters.DbPassword"] == PARAM_SECRET
    assert cfn_vals["Template.Parameters.DbPassword.Default"] == DEFAULT_SECRET
    assert cfn_vals["Template.Parameters.Size.Default"] == "3"
    assert cfn_vals["Template.Parameters.ApiKey.Default"] == "yaml-default-not-real"
    assert "Template.Parameters.NoDefault.Default" not in cfn_vals
    assert cfn_vals["Parameters.NoDefault"] == "given-at-create"

    records = [
        json.loads(line) for line in (folder / secrets_sweep.EXTRACT_JSONL).read_text().splitlines()
    ]
    assert {"account_id": "123456789012", "region": REGION, "service": "lambda",
            "resource_name": "with-env", "location": "Environment.Variables.MULTI",
            "value": "a\tb\nc\\d"}.items() <= next(
        r for r in records if r["location"] == "Environment.Variables.MULTI").items()  # fmt: skip

    tpl = folder / "templates" / "123456789012" / REGION
    assert json.loads((tpl / "app-json.json").read_text())["Parameters"]["DbPassword"]
    assert "!Sub" in (tpl / "app-yaml.yaml").read_text()

    by_source = {r["source"]: r for r in m["results"]}
    assert by_source["lambda_env"]["resources"] == 2 and by_source["lambda_env"]["values"] == 2
    assert by_source["cfn_template"]["files"] == 2

    # The manifest (all the UI reads) never holds values.
    manifest_text = (folder / secrets_sweep.MANIFEST).read_text()
    for secret in (LAMBDA_SECRET, DEFAULT_SECRET, PARAM_SECRET):
        assert secret not in manifest_text
    # The call log keeps request parameters only, never response bodies.
    assert LAMBDA_SECRET not in (folder / "api_calls.json").read_text()

    # Owner-only, whatever the umask.
    assert stat.S_IMODE((eng.root / "secrets").stat().st_mode) == 0o700
    for p in folder.rglob("*"):
        assert stat.S_IMODE(p.stat().st_mode) == (0o700 if p.is_dir() else 0o600), p

    listed = secrets_sweep.list_sweeps(eng)
    assert [s["name"] for s in listed] == [folder.name]


def test_no_resources_is_ok_and_empty(eng: engagement.Engagement, session: AccountSession) -> None:
    result = secrets_sweep.run_sweep(eng, session, [REGION])
    assert result.manifest["status"] == "OK" and result.total_values == 0
    assert rows(result.folder) == []


def test_access_denied_is_error_not_clean(
    eng: engagement.Engagement, session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_stacks()
    deny(monkeypatch, LambdaCollector, "functions", "lambda")
    result = secrets_sweep.run_sweep(eng, session, [REGION])
    m = result.manifest
    assert m["status"] == "ERROR"
    status = {r["source"]: r["status"] for r in m["results"]}
    assert status == {"lambda_env": "ERROR", "cfn_stack_params": "OK", "cfn_template": "OK"}
    assert m["errors"][0]["source"] == "lambda_env"
    assert m["errors"][0]["error_type"] == "AccessDenied"


def test_one_template_failing_is_partial(
    eng: engagement.Engagement, session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_stacks()
    deny(monkeypatch, CloudFormationCollector, "template", "cloudformation")
    m = secrets_sweep.run_sweep(eng, session, [REGION], ["cfn_template"]).manifest
    assert m["status"] == "PARTIAL" and m["sources"] == ["cfn_template"]
    assert len(m["errors"]) == 2 and all(e["resource"] for e in m["errors"])


def test_unexpected_failure_still_writes_manifest(
    eng: engagement.Engagement, session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: object, **_k: object) -> object:
        raise RuntimeError("disk full")

    monkeypatch.setattr(LambdaCollector, "functions", boom)
    with pytest.raises(RuntimeError):
        secrets_sweep.run_sweep(eng, session, [REGION], ["lambda_env"])
    [m] = secrets_sweep.list_sweeps(eng)
    assert m["status"] == "FAILED" and "disk full" in m["failure"]


def test_sources_and_regions_are_validated(
    eng: engagement.Engagement, session: AccountSession
) -> None:
    with pytest.raises(secrets_sweep.SweepError, match="unknown source"):
        secrets_sweep.select_sources(["nope"])
    with pytest.raises(secrets_sweep.SweepError, match="no enabled region"):
        secrets_sweep.run_sweep(eng, session, ["xx-nowhere-1"])
    assert not (eng.root / "secrets").exists()  # nothing written before a valid start


def test_parse_template_variants() -> None:
    text, ext, doc = secrets_sweep.parse_template({"Parameters": {}})
    assert ext == "json" and doc == {"Parameters": {}} and text.endswith("\n")
    assert secrets_sweep.parse_template('{"A": 1}')[1:] == ("json", {"A": 1})
    _, ext, doc = secrets_sweep.parse_template("A: !Ref B\nC: !GetAtt [D, E]\n")
    assert ext == "yaml" and doc == {"A": "B", "C": ["D", "E"]}
    assert secrets_sweep.parse_template("a: [unclosed")[1:] == ("yaml", None)


def test_tsv_escape_and_safe_name() -> None:
    assert secrets_sweep.tsv_escape("a\tb\r\nc\\") == "a\\tb\\r\\nc\\\\"
    assert secrets_sweep.safe_name("../../etc/passwd") == "etc_passwd"


def test_agents_can_never_read_the_sweep_folder() -> None:
    deny_rules = settings()["permissions"]["deny"]
    assert "Read(/secrets/**)" in deny_rules and "Edit(/secrets/**)" in deny_rules
    assert '"secrets"' in GUARD.split("READABLE")[0]
