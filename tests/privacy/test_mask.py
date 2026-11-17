"""Pseudonymisation: nothing real leaks, meaning survives, round-trip restores (D-055)."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from awsccr import cli, engagement
from awsccr.privacy.mask import mask_run, unmask_tree, verify
from awsccr.privacy.tokens import TokenMap

ACCOUNT = "123456789012"
REAL = [
    ACCOUNT,
    "acme-payments-prod",  # bucket
    "alice.smith",  # IAM user
    "PaymentsDeployRole",  # role
    "sg-0abc1234def567890",
    "vpc-0123456789abcdef0",
    "AIDAEXAMPLEUNIQUEID01",
    "203.0.113.25",
    "ops@acme.example.com",
    "db.acme-internal.com",
    "Acme Corp",
    "acme-profile",
    "1b4e28ba-2fa1-11d2-883f-0016d3cca427",
]


def resource(rtype: str, name: str, rid: str, arn: str, **details: Any) -> dict[str, Any]:
    return {
        "resource_type": rtype, "resource_name": name, "resource_id": rid,
        "resource_arn": arn, "account_id": ACCOUNT, "region": "eu-west-1",
        "compliant": False, "reason": f"{name} is exposed", "details": details,
    }  # fmt: skip


def make_run(root: Path) -> Path:
    run = root / "runs" / "Acme Corp" / "20260101T000000Z"
    check = {"check_id": "S3-01", "title": "S3 Bucket Public Access", "remarks": "see docs"}
    resources = [
        resource("s3-bucket", "acme-payments-prod", "acme-payments-prod",
                 "arn:aws:s3:::acme-payments-prod", policy_principal="alice.smith"),
        resource("iam-user", "alice.smith", "alice.smith",
                 f"arn:aws:iam::{ACCOUNT}:user/alice.smith", user_id="AIDAEXAMPLEUNIQUEID01",
                 policies=[{"name": "AdministratorAccess",
                            "arn": "arn:aws:iam::aws:policy/AdministratorAccess"}]),
        resource("security-group", "default (vpc-0123456789abcdef0)", "sg-0abc1234def567890",
                 f"arn:aws:ec2:eu-west-1:{ACCOUNT}:security-group/sg-0abc1234def567890",
                 description="opened for ops@acme.example.com", source="203.0.113.25/32",
                 endpoint="db.acme-internal.com", key="1b4e28ba-2fa1-11d2-883f-0016d3cca427",
                 trusted_role=f"arn:aws:iam::{ACCOUNT}:role/PaymentsDeployRole"),
        resource("config-recorder", "AWS Config", f"{ACCOUNT}:eu-west-1:config-recorder", ""),
    ]  # fmt: skip
    doc = {"check": check, "resources": resources, "evidence": [], "notes": []}
    folder = run / "s3" / "s3_bucket_public_access"
    folder.mkdir(parents=True)
    (folder / "all_resources.json").write_text(json.dumps(doc))
    csv = "resource_name,resource_arn,account_id\n" + "\n".join(
        f"{r['resource_name']},{r['resource_arn']},{ACCOUNT}" for r in resources
    )
    (folder / "all_resources.csv").write_text(csv)
    summary = {"run": {"client": "Acme Corp", "accounts": [{"name": "acme-profile",
               "account_id": ACCOUNT}], "regions": ["eu-west-1"]}, "checks": []}  # fmt: skip
    (run / "summary.json").write_text(json.dumps(summary))
    return run


@pytest.fixture
def masked(tmp_path: Path) -> tuple[Path, Path, Any]:
    run = make_run(tmp_path)
    result = mask_run(run, tmp_path / "masked", tmp_path / "vault" / "token_map.json")
    return run, tmp_path / "vault" / "token_map.json", result


def all_text(folder: Path) -> str:
    return "\n".join(p.read_text() for p in sorted(folder.rglob("*")) if p.is_file())


def test_no_real_identifier_survives(masked: tuple[Path, Path, Any]) -> None:
    _, _, result = masked
    text = all_text(result.masked_dir)
    for real in REAL:
        assert real not in text, real
    assert result.problems == []


def test_meaning_is_kept(masked: tuple[Path, Path, Any]) -> None:
    _, _, result = masked
    doc = json.loads(
        (result.masked_dir / "s3/s3_bucket_public_access/all_resources.json").read_text()
    )
    names = [r["resource_name"] for r in doc["resources"]]
    assert names[0].startswith("S3-BUCKET-") and names[1].startswith("IAM-USER-")
    assert names[2].startswith("default (VPC-")  # composite masked piecewise
    assert names[3] == "AWS Config"  # synthetic account-level resource kept readable
    assert doc["resources"][1]["details"]["policies"][0]["name"] == "AdministratorAccess"
    assert doc["resources"][0]["region"] == "eu-west-1"
    assert doc["check"]["title"] == "S3 Bucket Public Access"
    assert doc["resources"][2]["details"]["source"].endswith("/32")
    assert "arn:aws:iam::ACCOUNT-1:role/" in doc["resources"][2]["details"]["trusted_role"]


def test_tokens_stable_across_runs_and_vault_private(tmp_path: Path) -> None:
    run = make_run(tmp_path)
    vault = tmp_path / "vault" / "token_map.json"
    first = mask_run(run, tmp_path / "masked1", vault)
    second = mask_run(run, tmp_path / "masked2", vault)
    assert second.tokens_added == 0
    assert all_text(first.masked_dir) == all_text(second.masked_dir)
    assert stat.S_IMODE(vault.stat().st_mode) == 0o600


def test_unmask_round_trip(masked: tuple[Path, Path, Any], tmp_path: Path) -> None:
    _, vault, _ = masked
    tokens = TokenMap.load(vault)
    report = tmp_path / "report"
    report.mkdir()
    (report / "finding.md").write_text("Bucket S3-BUCKET-1 in ACCOUNT-1 (not ACCOUNT-12).")
    unmask_tree(report, tmp_path / "exports", tokens)
    out = (tmp_path / "exports" / "finding.md").read_text()
    assert out == f"Bucket acme-payments-prod in {ACCOUNT} (not ACCOUNT-12)."


def test_verify_catches_planted_leak(masked: tuple[Path, Path, Any]) -> None:
    _, vault, result = masked
    target = result.masked_dir / "s3/s3_bucket_public_access/all_resources.csv"
    target.write_text(target.read_text() + "\nleak,alice.smith,x")
    problems = verify(result.masked_dir, TokenMap.load(vault))
    assert any("real identifier" in p for p in problems)
    assert all("alice" not in p for p in problems)  # messages never echo the value
    target.write_text("ip,10.1.2.3\n")
    assert any("IP address" in p for p in verify(result.masked_dir, TokenMap.load(vault)))


def test_cli_mask_and_unmask(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    eng = engagement.create(tmp_path / "e", "Acme Corp")
    make_run(eng.root)
    assert cli.main(["mask", "--engagement", str(eng.root)]) == 0
    assert "verification passed" in capsys.readouterr().out
    masked_dir = eng.path("masked") / "20260101T000000Z"
    assert "acme-payments-prod" not in all_text(masked_dir)
    (eng.path("report") / "f.md").write_text("S3-BUCKET-1")
    assert cli.main(["unmask", "--engagement", str(eng.root), str(eng.path("report"))]) == 0
    assert (eng.path("exports") / "report" / "f.md").read_text() == "acme-payments-prod"


def test_cli_mask_without_runs(tmp_path: Path) -> None:
    eng = engagement.create(tmp_path / "e", "Acme")
    assert cli.main(["mask", "--engagement", str(eng.root)]) == 2


def test_aws_path_words_are_not_client_values() -> None:
    """D-101: ``aws`` from ``/aws/lambda/x`` must not become a token or a leak."""
    from awsccr.privacy.mask import Masker, collect, text_problems

    arn = f"arn:aws:logs:eu-west-1:{ACCOUNT}:log-group:/aws/lambda/acme-payments"
    found = collect([{"resources": [{"resource_type": "log-group", "resource_name": "x",
                                     "resource_arn": arn, "details": {"arn": arn}}]}])  # fmt: skip
    assert "acme-payments" in found.names
    assert not {"aws", "lambda"} & set(found.names)

    tokens = TokenMap()
    old_token = tokens.token("aws", "logs-log-group")  # a map from before the fix
    tokens.token("aws-prod-logs", "s3-bucket")
    masked = Masker(tokens).text("arn:aws:s3:::aws-prod-logs and aws s3api get-bucket-logging")
    assert masked == "arn:aws:s3:::S3-BUCKET-1 and aws s3api get-bucket-logging"
    assert text_problems("aws lambda get-function --function-name x", tokens) == []
    assert text_problems("aws s3 ls aws-prod-logs", tokens) != []
    assert tokens.unmask(old_token) == "aws"  # old outputs still re-identify
