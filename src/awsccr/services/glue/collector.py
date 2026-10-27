"""Glue API access (regional). Configuration only."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class GlueCollector(Collector):
    service = "glue"

    def catalog_encryption(self) -> dict[str, Any]:
        return self.memo(
            "catalog_encryption",
            lambda: dict(
                self.call("get_data_catalog_encryption_settings").get(
                    "DataCatalogEncryptionSettings", {}
                )
            ),
        )

    def security_configurations(self) -> list[dict[str, Any]]:
        return self.memo(
            "security_configurations",
            lambda: self.paginate("get_security_configurations", "SecurityConfigurations"),
        )

    def jobs(self) -> list[dict[str, Any]]:
        return self.memo("jobs", lambda: self.paginate("get_jobs", "Jobs"))

    def crawlers(self) -> list[dict[str, Any]]:
        return self.memo("crawlers", lambda: self.paginate("get_crawlers", "Crawlers"))
