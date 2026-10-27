"""Amazon EFS API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector

POLICY_NOT_FOUND = "PolicyNotFound"


class EfsCollector(Collector):
    service = "efs"

    def file_systems(self) -> list[dict[str, Any]]:
        return self.memo(
            "file_systems", lambda: self.paginate("describe_file_systems", "FileSystems")
        )

    def backup_policy_status(self, fs_id: str) -> str | None:
        """Automatic backup status (ENABLED, DISABLED, ...), or None when no policy exists."""

        def fetch() -> str | None:
            try:
                resp = self.call("describe_backup_policy", FileSystemId=fs_id)
            except AwsCallError as exc:
                if exc.code == POLICY_NOT_FOUND:
                    return None
                raise
            return str((resp.get("BackupPolicy") or {}).get("Status") or "") or None

        return self.memo(("backup_policy", fs_id), fetch)
