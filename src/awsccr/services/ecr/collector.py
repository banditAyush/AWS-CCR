"""ECR API access (regional, private registry)."""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector

NO_POLICY = "RepositoryPolicyNotFoundException"


class EcrCollector(Collector):
    service = "ecr"

    def repositories(self) -> list[dict[str, Any]]:
        return self.memo(
            "repositories", lambda: self.paginate("describe_repositories", "repositories")
        )

    def repository_policy(self, name: str) -> str | None:
        """The repository policy text, or None when the repository has no policy."""

        def fetch() -> str | None:
            try:
                resp = self.call("get_repository_policy", repositoryName=name)
            except AwsCallError as exc:
                if exc.code == NO_POLICY:
                    return None
                raise
            return str(resp.get("policyText") or "") or None

        return self.memo(("policy", name), fetch)

    def registry_scanning(self) -> dict[str, Any]:
        """Registry scanning configuration: scanType and rules (frequency + filters)."""
        return self.memo(
            "registry_scanning",
            lambda: dict(
                self.call("get_registry_scanning_configuration").get("scanningConfiguration", {})
            ),
        )
