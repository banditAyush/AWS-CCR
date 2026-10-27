"""Amazon SageMaker API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class SageMakerCollector(Collector):
    service = "sagemaker"

    def notebook_instances(self) -> list[dict[str, Any]]:
        return self.memo(
            "notebooks",
            lambda: self.paginate("list_notebook_instances", "NotebookInstances"),
        )

    def notebook(self, name: str) -> dict[str, Any]:
        return self.memo(
            ("notebook", name),
            lambda: self.call("describe_notebook_instance", NotebookInstanceName=name),
        )

    def domains(self) -> list[dict[str, Any]]:
        return self.memo("domains", lambda: self.paginate("list_domains", "Domains"))

    def domain(self, domain_id: str) -> dict[str, Any]:
        return self.memo(
            ("domain", domain_id), lambda: self.call("describe_domain", DomainId=domain_id)
        )
