"""Optional client context resolving TBD severities (D-076)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from awsccr import cli, engagement
from awsccr.core import postprocess
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.catalog import RatingOption, default_catalog
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckResult, Resource, Status
from awsccr.core.postprocess import PostContext, PostOptions
from awsccr.core.registry import RegisteredCheck
from awsccr.core.runner import AccountTarget, CheckOutcome, RunInfo, RunResult, execute
from awsccr.core.session import AccountSession
from awsccr.rating import resolve
from awsccr.rating.conditions import parse_condition, parse_rows, select
from awsccr.rating.context import ContextError, load_context, parse_context
from awsccr.rating.context_step import apply_context
from awsccr.reporting.output import write_run

ACCOUNT = "123456789012"
T = "2026-01-01T00:00:00Z"

# Reviewed: these TBD checks have rating conditions that need facts the tool
# does not have (business judgement, usage history, other services), so they
# always stay TBD for the reviewer.
UNPARSED = {
    "EC2-04",  # public-facing apps, instance roles
    "EC2-05",  # IMDS reachable via a public instance
    "EC2-07",  # NACL restrictiveness
    "IAM-01",  # root usage for admin actions + MFA
    "IAM-02",  # virtual MFA present/absent
    "IAM-03",  # root keys used/unused/disabled
    "IAM-04",  # password policy strength x privilege
    "IAM-09",  # high/low privilege
    "IAM-10",  # privilege, who can modify the trust policy
    "IAM-16",  # few vs many accounts
    "VPC-01",  # security group restrictiveness
    "CT-04",  # external logging service
    "CT-05",  # external logging service (row severity N/A)
    "SNS-02",  # topic URL in a public codebase
    "SNS-03",  # topic URL in a public codebase
    "ELB-02",  # no rating rows
}


def res(rid: str, compliant: bool = False, **details: object) -> Resource:
    return Resource(
        resource_type="thing",
        name=rid,
        id=rid,
        account_id=ACCOUNT,
        region="us-east-1",
        compliant=compliant,
        reason="r",
        arn=f"arn:aws:ec2:us-east-1:{ACCOUNT}:snapshot/{rid}",
        details=dict(details),
    )


def outcome(
    check_id: str,
    *resources: Resource,
    status: Status = Status.VULNERABLE,
    config: ChecksConfig | None = None,
) -> CheckOutcome:
    entry = default_catalog().get(check_id)
    result = CheckResult(
        check_id=check_id, resources=list(resources), account_id=ACCOUNT, region="us-east-1"
    )
    return CheckOutcome(
        entry=entry,
        rating=resolve(entry, config),
        status=status,
        reason="",
        results=[result],
        started_at=T,
        ended_at=T,
    )


def make_run(*outcomes: CheckOutcome) -> RunResult:
    info = RunInfo(
        client="Acme",
        accounts=[{"name": "test", "account_id": ACCOUNT, "regions": ["us-east-1"]}],
        regions=["us-east-1"],
        global_home_region="us-east-1",
        started_at=T,
        ended_at=T,
    )
    return RunResult(info=info, outcomes=list(outcomes))


def contextualise(
    run: RunResult, tmp_path: Path, text: str, config: ChecksConfig | None = None
) -> None:
    path = tmp_path / "context.yaml"
    path.write_text(text)
    apply_context(run, PostContext(CollectorCache(), config or ChecksConfig(), PostOptions(path)))


def by_id(run: RunResult, check_id: str) -> CheckOutcome:
    return next(o for o in run.outcomes if o.entry.check_id == check_id)


def sample() -> RunResult:
    return make_run(
        outcome("EC2-01", res("snap-a", encrypted=False), res("snap-b", True, encrypted=False)),
        outcome("S3-07", res("bucket-a", rating_condition="Encryption present, not using CMK")),
        outcome("EC2-04", res("i-1")),
        outcome("IAM-14", res("group-a")),
    )


# --- catalog walk -----------------------------------------------------------


def test_every_tbd_check_is_parsed_or_reviewed_unparsed() -> None:
    tbd = [e for e in default_catalog().all() if e.severity == "TBD" and not e.retired]
    parsed = {e.check_id for e in tbd if parse_rows(e) is not None}
    unparsed = {e.check_id for e in tbd} - parsed
    assert unparsed == UNPARSED
    assert len(parsed) == 30


def test_parse_condition() -> None:
    assert parse_condition("Snapshot isn't Encrypted, Critical data") == {
        "encrypted": False,
        "critical_data": True,
    }
    assert parse_condition("Encryption present, not using CMK") == {"encrypted": True, "cmk": False}
    assert parse_condition('"Block Public Access" off, Public access allowed') == {
        "block_public_access": False,
        "public": True,
    }
    assert parse_condition("Function URL using IAM auth type ") == {"auth": "iam"}
    assert parse_condition("Usage for admin actions, Root account MFA absent") is None
    assert parse_condition("Public, Private") is None
    assert parse_condition(None) is None


def test_select_takes_max_and_respects_undecided_higher_rows() -> None:
    low = RatingOption("Encrypted", "Low", "Low", "Low")
    high = RatingOption("Public", "High", "High", "High")
    crit = RatingOption("Critical data", "Critical", "High", "Critical")
    rows = [(low, {"encrypted": True}), (high, {"public": True})]
    assert select(rows, {"encrypted": True, "public": True}) == high
    assert select(rows, {"encrypted": True, "public": False}) == low
    # The High row might apply (public unknown): do not settle for Low.
    assert select(rows, {"encrypted": True}) is None
    # An undecided row with a lower severity does not block.
    assert select([*rows, (crit, {"critical_data": True})], {"encrypted": True}) is None
    rows2 = [(high, {"public": True}), (low, {"encrypted": True})]
    assert select(rows2, {"public": True}) == high


# --- the step -----------------------------------------------------------------


def test_no_context_file_output_is_byte_identical(tmp_path: Path) -> None:
    plain = sample()
    write_run(plain, tmp_path / "a", timestamp="20260101T000000Z")
    stepped = sample()
    # Only the context step: other steps (e.g. the exposure inventory) add their own files.
    postprocess.apply(
        stepped, PostContext(CollectorCache(), ChecksConfig(), PostOptions()), [apply_context]
    )
    write_run(stepped, tmp_path / "b", timestamp="20260101T000000Z")
    a_files = sorted(p.relative_to(tmp_path / "a") for p in (tmp_path / "a").rglob("*.*"))
    b_files = sorted(p.relative_to(tmp_path / "b") for p in (tmp_path / "b").rglob("*.*"))
    assert a_files == b_files and a_files
    for rel in a_files:
        assert (tmp_path / "a" / rel).read_bytes() == (tmp_path / "b" / rel).read_bytes(), rel


def test_production_resolves(tmp_path: Path) -> None:
    run = sample()
    contextualise(run, tmp_path, "environment: production\n")
    ec2 = by_id(run, "EC2-01")
    vuln = ec2.vulnerable_resources[0]
    assert (vuln.severity, vuln.severity_source) == ("High", "context")
    assert ec2.rating.severity == "High" and ec2.rating.source == "context"
    assert len(ec2.rating.rating_options) == 3
    assert next(r for r in ec2.resources if r.compliant).severity is None
    s3 = by_id(run, "S3-07")
    assert s3.rating.severity == "Low" and s3.vulnerable_resources[0].severity == "Low"
    # Unparsed and non-TBD checks are untouched.
    assert by_id(run, "EC2-04").rating.severity == "TBD"
    assert by_id(run, "EC2-04").vulnerable_resources[0].severity is None
    iam = by_id(run, "IAM-14")
    assert iam.rating.source == "catalog" and iam.vulnerable_resources[0].severity is None
    ctx = run.summary_extras["context"]
    assert ctx["environment"] == "production" and ctx["critical_data"] == "auto"
    assert ctx["effective_critical_data"] is True and len(ctx["sha256"]) == 64
    assert ctx["resolved_checks"] == ["EC2-01", "S3-07"]
    assert ctx["unresolved_checks"] == ["EC2-04"]
    assert ctx["notes"] == [
        "EC2-04: rating conditions are not machine-readable; severity stays TBD."
    ]
    assert run.check_extras["EC2-01"]["context_severity"] == {
        "resolved_resources": 1,
        "unresolved_resources": 0,
    }


def test_development(tmp_path: Path) -> None:
    run = make_run(
        outcome("EC2-01", res("snap-a", encrypted=False)),
        outcome("EC2-03", res("ami-a", encrypted=False)),
    )
    contextualise(run, tmp_path, "environment: development\n")
    assert by_id(run, "EC2-01").rating.severity == "Medium"
    assert by_id(run, "EC2-03").rating.severity == "Informational"


def test_explicit_critical_data_beats_environment(tmp_path: Path) -> None:
    run = make_run(outcome("EC2-01", res("snap-a", encrypted=False)))
    contextualise(run, tmp_path, "environment: development\ncritical_data: true\n")
    assert by_id(run, "EC2-01").rating.severity == "High"


@pytest.mark.parametrize("text", ["environment: staging\n", "environment: other\n", "{}\n", ""])
def test_unknown_critical_data_stays_tbd(tmp_path: Path, text: str) -> None:
    run = make_run(
        outcome("EC2-01", res("snap-a", encrypted=False), res("snap-b", encrypted=True)),
        outcome("EC2-02", res("vol-a", encrypted=False)),  # public is never known
    )
    contextualise(run, tmp_path, text)
    ec2 = by_id(run, "EC2-01")
    a, b = ec2.vulnerable_resources
    assert a.severity is None and b.severity == "Low"  # encrypted row needs no business fact
    assert ec2.rating.severity == "TBD" and ec2.rating.source == "catalog"
    assert by_id(run, "EC2-02").rating.severity == "TBD"
    assert run.summary_extras["context"]["unresolved_checks"] == ["EC2-01", "EC2-02"]
    assert run.check_extras["EC2-01"]["context_severity"]["unresolved_resources"] == 1


def test_resource_override_glob(tmp_path: Path) -> None:
    run = make_run(
        outcome("EC2-01", res("snap-prod-1", encrypted=False), res("snap-dev-1", encrypted=False))
    )
    text = (
        "environment: development\n"
        "resources:\n"
        "  - match: 'arn:aws:ec2:*:snapshot/snap-prod-*'\n"
        "    critical_data: true\n"
    )
    contextualise(run, tmp_path, text)
    ec2 = by_id(run, "EC2-01")
    prod, dev = ec2.vulnerable_resources
    assert (prod.severity, dev.severity) == ("High", "Medium")
    assert ec2.rating.severity == "High"  # check level = max


def test_override_environment_and_conflicts(tmp_path: Path) -> None:
    ctx = parse_context(
        {
            "environment": "production",
            "resources": [
                {"match": "snap-dev*", "environment": "development"},
                {"match": "snap-stage*", "environment": "staging"},
                {"match": "snap-x*", "critical_data": False},
                {"match": "snap-x1", "critical_data": True},
            ],
        }
    )
    assert ctx.critical_for(res("snap-dev-1")) is False
    assert ctx.critical_for(res("snap-stage-1")) is None
    assert ctx.critical_for(res("snap-x2")) is False
    assert ctx.critical_for(res("snap-x1")) is True  # true wins among overrides
    assert ctx.critical_for(res("other")) is True


def test_checks_yaml_override_wins(tmp_path: Path) -> None:
    config = ChecksConfig(severity_overrides={"EC2-01": "Low"})
    run = make_run(outcome("EC2-01", res("snap-a", encrypted=False), config=config))
    contextualise(run, tmp_path, "environment: production\n", config)
    ec2 = by_id(run, "EC2-01")
    assert ec2.rating.severity == "Low" and ec2.rating.source == "override"
    assert ec2.vulnerable_resources[0].severity is None
    assert "EC2-01" not in run.check_extras


def test_non_vulnerable_status_keeps_check_tbd(tmp_path: Path) -> None:
    run = make_run(outcome("EC2-01", res("snap-a", encrypted=False), status=Status.ERROR))
    contextualise(run, tmp_path, "environment: production\n")
    ec2 = by_id(run, "EC2-01")
    assert ec2.vulnerable_resources[0].severity == "High"
    assert ec2.rating.severity == "TBD"


# --- validation ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("environmnet: production\n", "unknown key"),
        ("environment: prod\n", "environment must be one of"),
        ("critical_data: maybe\n", "critical_data must be"),
        ("resources: {}\n", "resources must be a list"),
        ("resources:\n  - critical_data: true\n", "match must be"),
        ("resources:\n  - match: x\n", "set critical_data and/or environment"),
        ("resources:\n  - match: x\n    critical: true\n", "unknown key"),
        ("- a\n", "must be a mapping"),
        ("environment: [\n", "not valid YAML"),
    ],
)
def test_validation_errors(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "context.yaml"
    path.write_text(text)
    with pytest.raises(ContextError, match=message):
        load_context(path)


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ContextError, match="cannot read"):
        load_context(tmp_path / "nope.yaml")
    assert issubclass(ContextError, ValueError)


def test_example_file_is_valid() -> None:
    ctx = load_context(Path(__file__).resolve().parents[2] / "config" / "context.example.yaml")
    assert ctx.environment == "production" and ctx.critical_data is None
    assert len(ctx.resources) == 2


def test_cli_reports_invalid_context_as_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "context.yaml"
    path.write_text("environment: prod\n")
    rc = cli.main(["run", "--client", "x", "--profile", "p", "--context", str(path)])
    assert rc == 2
    assert "environment must be one of" in capsys.readouterr().err


def test_engagement_does_not_create_context(tmp_path: Path) -> None:
    eng = engagement.create(tmp_path / "eng", "Acme")
    assert not (eng.root / "context.yaml").exists()
    assert eng.post_options().context_path is None


# --- end to end ---------------------------------------------------------------


class Snapshots(Check):
    id = "EC2-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        for sid, encrypted, public in (
            ("snap-1", False, True),
            ("snap-2", True, True),
            ("snap-3", False, False),
        ):
            result.add(
                ctx.resource(
                    "ebs-snapshot",
                    name=sid,
                    id=sid,
                    arn=ctx.arn("ec2", f"snapshot/{sid}", account=False),
                    compliant=not public,
                    reason="public" if public else "private",
                    details={"encrypted": encrypted, "public": public},
                )
            )
        return result


def test_end_to_end(session: AccountSession, tmp_path: Path) -> None:
    path = tmp_path / "context.yaml"
    path.write_text("environment: production\n")
    registered = RegisteredCheck(
        check=Snapshots(), entry=default_catalog().get("EC2-01"), module="x"
    )
    run = execute(
        [registered],
        [AccountTarget(session, ["us-east-1"])],
        client="Acme",
        post=PostOptions(context_path=path),
    )
    run_dir = write_run(run, tmp_path / "out", timestamp="20260101T000000Z")
    folder = run_dir / "ec2" / "ebs_snapshot_publicly_accessible"

    with (folder / "vulnerable_resources.csv").open() as f:
        rows = {r["resource_id"]: r for r in csv.DictReader(f)}
    assert {k: r["severity"] for k, r in rows.items()} == {"snap-1": "High", "snap-2": "Low"}
    assert {r["account_id"] for r in rows.values()} == {ACCOUNT}

    doc = json.loads((folder / "all_resources.json").read_text())
    by = {r["resource_id"]: r for r in doc["resources"]}
    assert by["snap-1"]["severity_source"] == "context"
    assert "severity" not in by["snap-3"]
    with (folder / "all_resources.csv").open() as f:
        private = next(r for r in csv.DictReader(f) if r["resource_id"] == "snap-3")
    assert private["severity"] == "High"  # check level, as before

    summary = json.loads((run_dir / "summary.json").read_text())
    row = next(c for c in summary["checks"] if c["check_id"] == "EC2-01")
    assert row["severity"] == "High"
    assert row["context_severity"] == {"resolved_resources": 2, "unresolved_resources": 0}
    assert summary["context"]["resolved_checks"] == ["EC2-01"]
    assert "postprocess_errors" not in summary
