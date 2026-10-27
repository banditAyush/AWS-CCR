"""BACKUP-01..BACKUP-03 on moto vaults; policies and notifications are fixtures
(moto lacks GetBackupVaultAccessPolicy and GetBackupVaultNotifications)."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.backup.checks.backup_vaults_not_encrypted_using_cmks import (
    BackupVaultsNotEncryptedUsingCmks as VaultCmk,
)
from awsccr.services.backup.checks.no_alerts_for_failed_backup_jobs import (
    NoAlertsForFailedBackupJobs as Alerts,
)
from awsccr.services.backup.checks.no_alerts_for_failed_backup_jobs import rule_vaults
from awsccr.services.backup.checks.no_backup_vault_access_policy_configured import (
    NoBackupVaultAccessPolicyConfigured as VaultPolicy,
)
from awsccr.services.backup.checks.no_backup_vault_access_policy_configured import (
    denies_deletion,
)
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.kms.collector import KmsCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
TOPIC = "arn:aws:sns:us-east-1:123456789012:alerts"
DENY_DELETE = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"],
                "Resource": "*",
            }
        ],
    }
)
ALLOW_ONLY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "backup:*", "Resource": "*"}],
    }
)


@pytest.fixture
def backup(aws: None) -> Any:
    return boto3.client("backup", region_name=REGION)


def vault(backup: Any, name: str, **kw: Any) -> str:
    arn: str = backup.create_backup_vault(BackupVaultName=name, **kw)["BackupVaultArn"]
    return arn


# ----------------------------------------------------------------- BACKUP-01


def test_vault_policy(
    session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("none", "allow", "deny", "bad"):
        vault(backup, name)
    policies = {"allow": ALLOW_ONLY, "deny": DENY_DELETE, "bad": "not json"}
    monkeypatch.setattr(BackupCollector, "vault_access_policy", lambda self, n: policies.get(n))
    result, status = run_check(VaultPolicy(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["none"].compliant and "No vault access policy" in res["none"].reason
    assert not res["allow"].compliant and "does not deny" in res["allow"].reason
    assert not res["bad"].compliant and "could not be parsed" in res["bad"].reason
    assert res["deny"].compliant


def test_denies_deletion_patterns() -> None:
    def doc(**stmt: Any) -> str:
        return json.dumps({"Statement": [{"Effect": "Deny", "Principal": "*", **stmt}]})

    assert denies_deletion(doc(Action="backup:Delete*"))
    assert denies_deletion(doc(Action="*"))
    assert denies_deletion(doc(NotAction="backup:StartBackupJob"))
    assert not denies_deletion(doc(NotAction="backup:Delete*"))
    assert not denies_deletion(doc(Action="backup:StartBackupJob"))


def test_vault_policy_clean(
    session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault(backup, "deny")
    monkeypatch.setattr(BackupCollector, "vault_access_policy", lambda self, n: DENY_DELETE)
    _, status = run_check(VaultPolicy(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_vault_policy_not_found_means_none(
    session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault(backup, "v")

    def not_found(self: BackupCollector, method: str, **kw: Any) -> Any:
        raise AwsCallError("backup", method, "ResourceNotFoundException", "no policy")

    monkeypatch.setattr(BackupCollector, "call", not_found)
    result, status = run_check(VaultPolicy(), session, REGION)
    assert status is Status.VULNERABLE and not result.resources[0].details["access_policy"]


# ----------------------------------------------------------------- BACKUP-02


def test_vault_cmk(session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    vault(backup, "cmk", EncryptionKeyArn=cmk)
    vault(backup, "default")  # moto reports no key: not a CMK
    vault(backup, "managed", EncryptionKeyArn="arn:aws:kms:us-east-1:123456789012:key/aws-1")
    real = KmsCollector.describe_key

    def describe(self: KmsCollector, key: str) -> dict[str, Any]:
        return {"KeyManager": "AWS"} if key.endswith("aws-1") else real(self, key)

    monkeypatch.setattr(KmsCollector, "describe_key", describe)
    result, status = run_check(VaultCmk(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert res["cmk"].compliant
    assert not res["default"].compliant and not res["managed"].compliant
    assert "AWS managed" in res["managed"].reason


def test_vault_cmk_aws_owned(session: AccountSession, aws: None, monkeypatch: Any) -> None:
    monkeypatch.setattr(
        BackupCollector,
        "vaults",
        lambda self: [
            {
                "BackupVaultName": "airgap",
                "BackupVaultArn": "arn:v",
                "EncryptionKeyType": "AWS_OWNED_KMS_KEY",
            }
        ],
    )
    result, status = run_check(VaultCmk(), session, REGION)
    assert status is Status.VULNERABLE and "AWS owned" in result.resources[0].reason


def test_vault_cmk_clean_and_key_denied(
    session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    vault(backup, "cmk", EncryptionKeyArn=cmk)
    _, status = run_check(VaultCmk(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(VaultCmk(), session, REGION)
    assert status is Status.ERROR and not result.resources


# ----------------------------------------------------------------- BACKUP-03


def event_rule(name: str, pattern: dict[str, Any], *, target: bool = True) -> None:
    ev = boto3.client("events", region_name=REGION)
    ev.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED")
    if target:
        ev.put_targets(Rule=name, Targets=[{"Id": "1", "Arn": TOPIC}])


FAILED = {
    "source": ["aws.backup"],
    "detail-type": ["Backup Job State Change"],
    "detail": {"state": ["FAILED"]},
}


def test_alerts(session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("notified", "legacy", "started-only", "ruled", "nothing"):
        vault(backup, name)
    notif = {
        "notified": {"sns_topic_arn": TOPIC, "events": ["BACKUP_JOB_COMPLETED"]},
        "legacy": {"sns_topic_arn": TOPIC, "events": ["BACKUP_JOB_FAILED"]},
        "started-only": {"sns_topic_arn": TOPIC, "events": ["BACKUP_JOB_STARTED"]},
    }
    monkeypatch.setattr(BackupCollector, "vault_notifications", lambda self, n: notif.get(n))
    event_rule(
        "ruled-rule", {**FAILED, "detail": {"state": ["FAILED"], "backupVaultName": ["ruled"]}}
    )
    event_rule("no-target", FAILED, target=False)
    event_rule("success-only", {**FAILED, "detail": {"state": ["COMPLETED"]}})
    result, status = run_check(Alerts(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert res["notified"].compliant and res["legacy"].compliant
    assert res["ruled"].compliant and "ruled-rule" in res["ruled"].reason
    assert not res["started-only"].compliant and "do not include" in res["started-only"].reason
    assert not res["nothing"].compliant and "No vault notifications" in res["nothing"].reason


def test_alerts_clean_via_account_wide_rule(
    session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault(backup, "a")
    vault(backup, "b")
    monkeypatch.setattr(BackupCollector, "vault_notifications", lambda self, n: None)
    event_rule(
        "all-failures", {"source": ["aws.backup"], "detail-type": ["Backup Job State Change"]}
    )
    _, status = run_check(Alerts(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_rule_vaults() -> None:
    def rule(pattern: Any, state: str = "ENABLED") -> dict[str, Any]:
        return {"State": state, "EventPattern": json.dumps(pattern)}

    assert rule_vaults(rule(FAILED)) == ["*"]
    assert rule_vaults(rule({"source": ["aws.backup"]})) == ["*"]
    assert rule_vaults(rule(FAILED, "DISABLED")) is None
    assert rule_vaults(rule({"detail-type": ["Backup Job State Change"]})) is None
    assert rule_vaults(rule({"source": ["aws.ec2"]})) is None
    assert rule_vaults(rule({**FAILED, "detail": {"state": [{"anything-but": "x"}]}})) is None
    assert rule_vaults({"State": "ENABLED", "EventPattern": "nope"}) is None


def test_alerts_rules_denied_is_error(
    session: AccountSession, backup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault(backup, "a")
    monkeypatch.setattr(BackupCollector, "vault_notifications", lambda self, n: None)
    deny(monkeypatch, BackupCollector, "event_rules", "events")
    result, status = run_check(Alerts(), session, REGION)
    assert status is Status.ERROR and not result.resources


# ----------------------------------------------------------------- common


@pytest.mark.parametrize("check", [VaultPolicy, VaultCmk, Alerts])
def test_no_vaults_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, BackupCollector, "vaults", "backup")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


@pytest.mark.parametrize(
    ("check", "method"),
    [(VaultPolicy, "vault_access_policy"), (Alerts, "vault_notifications")],
)
def test_per_vault_denied(
    session: AccountSession,
    backup: Any,
    check: type,
    method: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault(backup, "v")
    deny(monkeypatch, BackupCollector, method, "backup")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources
