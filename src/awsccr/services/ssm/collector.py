"""SSM Parameter Store API access (regional). Metadata only: values are never read."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class SsmCollector(Collector):
    service = "ssm"

    def parameters(self) -> list[dict[str, Any]]:
        """DescribeParameters metadata (Name, Type, KeyId); never GetParameter(s)."""
        return self.memo("parameters", lambda: self.paginate("describe_parameters", "Parameters"))
