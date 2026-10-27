"""DynamoDB API access (regional). Table metadata only; items are never read."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class DynamoDbCollector(Collector):
    service = "dynamodb"

    def table_names(self) -> list[str]:
        return self.memo(
            "tables", lambda: [str(t) for t in self.paginate("list_tables", "TableNames")]
        )

    def table(self, name: str) -> dict[str, Any]:
        return self.memo(
            ("table", name),
            lambda: dict(self.call("describe_table", TableName=name).get("Table", {})),
        )

    def continuous_backups(self, name: str) -> dict[str, Any]:
        return self.memo(
            ("continuous_backups", name),
            lambda: dict(
                self.call("describe_continuous_backups", TableName=name).get(
                    "ContinuousBackupsDescription", {}
                )
            ),
        )

    def backups(self) -> list[dict[str, Any]]:
        """Every backup in the region (on-demand, system and AWS Backup)."""
        return self.memo(
            "backups", lambda: self.paginate("list_backups", "BackupSummaries", BackupType="ALL")
        )
