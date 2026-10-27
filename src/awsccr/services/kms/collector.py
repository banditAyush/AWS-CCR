"""KMS API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class KmsCollector(Collector):
    service = "kms"

    def describe_key(self, key_id: str) -> dict[str, Any]:
        """Key metadata (KeyManager, KeyState, ...). Accepts an ID, ARN or alias."""
        return self.memo(
            ("key", key_id),
            lambda: dict(self.call("describe_key", KeyId=key_id).get("KeyMetadata", {})),
        )
