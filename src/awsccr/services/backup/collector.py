"""AWS Backup API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector

NOT_FOUND = "ResourceNotFoundException"


class BackupCollector(Collector):
    service = "backup"

    def protected_resources(self) -> list[dict[str, Any]]:
        """Resources with at least one AWS Backup recovery point in this region."""
        return self.memo(
            "protected_resources",
            lambda: self.paginate("list_protected_resources", "Results"),
        )

    def vaults(self) -> list[dict[str, Any]]:
        """Backup vaults in this region (ListBackupVaults default: standard vaults)."""
        return self.memo("vaults", lambda: self.paginate("list_backup_vaults", "BackupVaultList"))

    def vault_access_policy(self, vault_name: str) -> str | None:
        """The vault access policy document, or None when none is set."""

        def fetch() -> str | None:
            try:
                resp = self.call("get_backup_vault_access_policy", BackupVaultName=vault_name)
            except AwsCallError as exc:
                if exc.code == NOT_FOUND:
                    return None
                raise
            return str(resp.get("Policy") or "") or None

        return self.memo(("vault_policy", vault_name), fetch)

    def vault_notifications(self, vault_name: str) -> dict[str, Any] | None:
        """SNS topic and events configured on the vault, or None when none are set."""

        def fetch() -> dict[str, Any] | None:
            try:
                resp = self.call("get_backup_vault_notifications", BackupVaultName=vault_name)
            except AwsCallError as exc:
                if exc.code == NOT_FOUND:
                    return None
                raise
            return {
                "sns_topic_arn": resp.get("SNSTopicArn"),
                "events": list(resp.get("BackupVaultEvents") or []),
            }

        return self.memo(("vault_notifications", vault_name), fetch)

    def event_rules(self) -> list[dict[str, Any]]:
        """EventBridge rules on the default bus (Backup job events are sent there)."""
        return self.memo(
            "event_rules", lambda: self.paginate("list_rules", "Rules", service="events")
        )

    def rule_targets(self, rule_name: str) -> list[dict[str, Any]]:
        return self.memo(
            ("rule_targets", rule_name),
            lambda: self.paginate(
                "list_targets_by_rule", "Targets", service="events", Rule=rule_name
            ),
        )
