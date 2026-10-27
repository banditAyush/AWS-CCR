"""ECR-01 exposed repositories, ECR-02 scan on push, ECR-03 CMK encryption."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ecr.checks.ecr_repo_not_encrypted_using_cmk import (
    EcrRepoNotEncryptedUsingCmk,
)
from awsccr.services.ecr.checks.ecr_repository_exposed import EcrRepositoryExposed
from awsccr.services.ecr.checks.scan_on_push_disabled_for_images import (
    ScanOnPushDisabledForImages,
)
from awsccr.services.ecr.collector import EcrCollector
from awsccr.services.kms.collector import KmsCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
FOREIGN = "1111" + "2222" + "3333"
ALL_CHECKS = [EcrRepositoryExposed, ScanOnPushDisabledForImages, EcrRepoNotEncryptedUsingCmk]


@pytest.fixture
def ecr(aws: None) -> Any:
    return boto3.client("ecr", region_name=REGION)


def repo(ecr: Any, name: str, **kw: Any) -> None:
    ecr.create_repository(repositoryName=name, **kw)


def policy(principal: Any) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "Pull",
                    "Effect": "Allow",
                    "Principal": principal,
                    "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                }
            ],
        }
    )


def test_exposed(session: AccountSession, ecr: Any) -> None:
    for name in ("public", "shared", "own", "none"):
        repo(ecr, name)
    ecr.set_repository_policy(repositoryName="public", policyText=policy("*"))
    ecr.set_repository_policy(
        repositoryName="shared", policyText=policy({"AWS": f"arn:aws:iam::{FOREIGN}:root"})
    )
    ecr.set_repository_policy(
        repositoryName="own", policyText=policy({"AWS": "arn:aws:iam::123456789012:root"})
    )
    result, status = run_check(EcrRepositoryExposed(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["public"].compliant and "Pull" in res["public"].reason
    assert res["shared"].details["foreign_accounts"] == [FOREIGN]
    assert res["own"].compliant and res["none"].compliant


def test_exposed_clean(session: AccountSession, ecr: Any) -> None:
    repo(ecr, "none")
    _, status = run_check(EcrRepositoryExposed(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_exposed_policy_denied(
    session: AccountSession, ecr: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo(ecr, "rr")
    deny(monkeypatch, EcrCollector, "repository_policy", "ecr")
    result, status = run_check(EcrRepositoryExposed(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_scan_on_push_basic(session: AccountSession, ecr: Any) -> None:
    repo(ecr, "repo-flag", imageScanningConfiguration={"scanOnPush": True})
    repo(ecr, "app-one")
    repo(ecr, "off")
    ecr.put_registry_scanning_configuration(
        scanType="BASIC",
        rules=[
            {
                "scanFrequency": "SCAN_ON_PUSH",
                "repositoryFilters": [{"filter": "app-*", "filterType": "WILDCARD"}],
            }
        ],
    )
    result, status = run_check(ScanOnPushDisabledForImages(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["repo-flag"].compliant and res["app-one"].compliant
    assert not res["off"].compliant
    assert result.evidence["registry_scanning"]["scanType"] == "BASIC"


def test_scan_on_push_enhanced_ignores_repo_flag(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    monkeypatch.setattr(
        EcrCollector,
        "repositories",
        lambda self: [
            {"repositoryName": "flag", "imageScanningConfiguration": {"scanOnPush": True}},
            {"repositoryName": "prod-api"},
        ],
    )
    monkeypatch.setattr(
        EcrCollector,
        "registry_scanning",
        lambda self: {
            "scanType": "ENHANCED",
            "rules": [
                {
                    "scanFrequency": "CONTINUOUS_SCAN",
                    "repositoryFilters": [{"filter": "prod-*", "filterType": "WILDCARD"}],
                }
            ],
        },
    )
    result, status = run_check(ScanOnPushDisabledForImages(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["flag"].compliant and "ignored" in res["flag"].reason
    assert res["prod-api"].compliant


def test_scan_on_push_clean(session: AccountSession, ecr: Any) -> None:
    repo(ecr, "rr", imageScanningConfiguration={"scanOnPush": True})
    _, status = run_check(ScanOnPushDisabledForImages(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_scan_registry_denied(
    session: AccountSession, ecr: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo(ecr, "rr", imageScanningConfiguration={"scanOnPush": True})
    deny(monkeypatch, EcrCollector, "registry_scanning", "ecr")
    _, status = run_check(ScanOnPushDisabledForImages(), session, REGION)
    assert status is Status.ERROR


def test_cmk(session: AccountSession, ecr: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    repo(ecr, "aes")
    repo(ecr, "cmk", encryptionConfiguration={"encryptionType": "KMS", "kmsKey": cmk})
    result, status = run_check(EcrRepoNotEncryptedUsingCmk(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["aes"].compliant and res["cmk"].compliant


def test_cmk_aws_managed(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    monkeypatch.setattr(
        EcrCollector,
        "repositories",
        lambda self: [
            {"repositoryName": "nokey", "encryptionConfiguration": {"encryptionType": "KMS"}},
            {
                "repositoryName": "managed",
                "encryptionConfiguration": {"encryptionType": "KMS", "kmsKey": "k1"},
            },
        ],
    )
    monkeypatch.setattr(KmsCollector, "describe_key", lambda self, k: {"KeyManager": "AWS"})
    result, status = run_check(EcrRepoNotEncryptedUsingCmk(), session, REGION)
    assert status is Status.VULNERABLE
    assert all(not r.compliant for r in result.resources) and len(result.resources) == 2
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, _ = run_check(EcrRepoNotEncryptedUsingCmk(), session, REGION)
    assert len(result.errors) == 1 and [r.id for r in result.resources] == ["nokey"]


def test_cmk_clean(session: AccountSession, ecr: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    repo(ecr, "cmk", encryptionConfiguration={"encryptionType": "KMS", "kmsKey": cmk})
    _, status = run_check(EcrRepoNotEncryptedUsingCmk(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_repositories_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, EcrCollector, "repositories", "ecr")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
