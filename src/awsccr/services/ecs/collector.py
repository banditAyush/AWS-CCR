"""ECS API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector

DESCRIBE_CLUSTERS_MAX = 100
DESCRIBE_SERVICES_MAX = 10
DESCRIBE_INSTANCES_MAX = 100


def _chunks(items: list[str], size: int) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


class EcsCollector(Collector):
    service = "ecs"

    def cluster_arns(self) -> list[str]:
        return self.memo("cluster_arns", lambda: self.paginate("list_clusters", "clusterArns"))

    def clusters(self) -> list[dict[str, Any]]:
        """DescribeClusters with SETTINGS (Container Insights) for every cluster."""

        def fetch() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            for batch in _chunks(self.cluster_arns(), DESCRIBE_CLUSTERS_MAX):
                resp = self.call("describe_clusters", clusters=batch, include=["SETTINGS"])
                out.extend(resp.get("clusters", []))
            return out

        return self.memo("clusters", fetch)

    def services(self, cluster_arn: str) -> list[dict[str, Any]]:
        def fetch() -> list[dict[str, Any]]:
            arns = self.paginate("list_services", "serviceArns", cluster=cluster_arn)
            out: list[dict[str, Any]] = []
            for batch in _chunks(arns, DESCRIBE_SERVICES_MAX):
                resp = self.call("describe_services", cluster=cluster_arn, services=batch)
                out.extend(resp.get("services", []))
            return out

        return self.memo(("services", cluster_arn), fetch)

    def container_instances(self, cluster_arn: str) -> list[dict[str, Any]]:
        def fetch() -> list[dict[str, Any]]:
            arns = self.paginate(
                "list_container_instances", "containerInstanceArns", cluster=cluster_arn
            )
            out: list[dict[str, Any]] = []
            for batch in _chunks(arns, DESCRIBE_INSTANCES_MAX):
                resp = self.call(
                    "describe_container_instances", cluster=cluster_arn, containerInstances=batch
                )
                out.extend(resp.get("containerInstances", []))
            return out

        return self.memo(("instances", cluster_arn), fetch)

    def latest_task_definition_arns(self) -> list[str]:
        """The newest ACTIVE revision of every task definition family (D-073)."""

        def fetch() -> list[str]:
            arns = self.paginate("list_task_definitions", "taskDefinitionArns", status="ACTIVE")
            latest: dict[str, tuple[int, str]] = {}
            for arn in arns:
                family, _, rev = str(arn).rsplit("/", 1)[-1].rpartition(":")
                revision = int(rev) if rev.isdigit() else 0
                if family not in latest or revision > latest[family][0]:
                    latest[family] = (revision, str(arn))
            return sorted(arn for _, arn in latest.values())

        return self.memo("latest_task_definitions", fetch)

    def task_definition(self, arn: str) -> dict[str, Any]:
        return self.memo(
            ("task_definition", arn),
            lambda: dict(
                self.call("describe_task_definition", taskDefinition=arn).get("taskDefinition", {})
            ),
        )
