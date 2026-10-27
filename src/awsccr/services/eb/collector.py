"""Elastic Beanstalk API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector

GONE = frozenset({"Terminated", "Terminating"})


class EbCollector(Collector):
    service = "elasticbeanstalk"

    def environments(self) -> list[dict[str, Any]]:
        """Environments that are not terminated."""
        return self.memo(
            "environments",
            lambda: [
                e
                for e in self.paginate(
                    "describe_environments", "Environments", IncludeDeleted=False
                )
                if e.get("Status") not in GONE
            ],
        )

    def environment_resources(self, env_id: str) -> dict[str, Any]:
        return self.memo(
            ("resources", env_id),
            lambda: dict(
                self.call("describe_environment_resources", EnvironmentId=env_id).get(
                    "EnvironmentResources", {}
                )
            ),
        )
