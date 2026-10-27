"""Secrets Manager API access (regional). Metadata only: secret values are never read."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class SecretsManagerCollector(Collector):
    service = "secretsmanager"

    def secrets(self) -> list[dict[str, Any]]:
        """ListSecrets metadata (KmsKeyId, RotationEnabled, ...); never GetSecretValue."""
        return self.memo("secrets", lambda: self.paginate("list_secrets", "SecretList"))
