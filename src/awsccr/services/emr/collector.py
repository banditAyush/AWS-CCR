"""EMR API access (regional). Only active clusters are evaluated."""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.collector import Collector

ACTIVE_STATES = ["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"]


class EmrCollector(Collector):
    service = "emr"

    def clusters(self) -> list[dict[str, Any]]:
        """Full descriptions of active clusters."""

        def fetch() -> list[dict[str, Any]]:
            summaries = self.paginate("list_clusters", "Clusters", ClusterStates=ACTIVE_STATES)
            return [
                dict(self.call("describe_cluster", ClusterId=s["Id"]).get("Cluster", {}))
                for s in summaries
            ]

        return self.memo("clusters", fetch)

    def security_configuration(self, name: str) -> dict[str, Any]:
        def fetch() -> dict[str, Any]:
            text = self.call("describe_security_configuration", Name=name).get(
                "SecurityConfiguration"
            )
            try:
                doc = json.loads(str(text or "{}"))
            except ValueError:
                return {}
            return doc if isinstance(doc, dict) else {}

        return self.memo(("secconf", name), fetch)

    def block_public_access(self) -> dict[str, Any]:
        return self.memo(
            "bpa",
            lambda: dict(
                self.call("get_block_public_access_configuration").get(
                    "BlockPublicAccessConfiguration", {}
                )
            ),
        )
