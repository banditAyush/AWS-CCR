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

    def all_keys(self) -> list[dict[str, Any]]:
        """Metadata for every key in the region (ListKeys + DescribeKey)."""

        def fetch() -> list[dict[str, Any]]:
            return [self.describe_key(str(k["KeyId"])) for k in self.paginate("list_keys", "Keys")]

        return self.memo("keys", fetch)

    def rotation_enabled(self, key_id: str) -> bool:
        return self.memo(
            ("rotation", key_id),
            lambda: bool(
                self.call("get_key_rotation_status", KeyId=key_id).get("KeyRotationEnabled")
            ),
        )

    def key_policy(self, key_id: str) -> str:
        return self.memo(
            ("policy", key_id),
            lambda: str(
                self.call("get_key_policy", KeyId=key_id, PolicyName="default").get("Policy") or ""
            ),
        )
