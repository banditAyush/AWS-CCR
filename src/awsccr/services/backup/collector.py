"""AWS Backup API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class BackupCollector(Collector):
    service = "backup"

    def protected_resources(self) -> list[dict[str, Any]]:
        """Resources with at least one AWS Backup recovery point in this region."""
        return self.memo(
            "protected_resources",
            lambda: self.paginate("list_protected_resources", "Results"),
        )
