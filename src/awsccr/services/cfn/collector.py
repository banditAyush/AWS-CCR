"""CloudFormation API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class CloudFormationCollector(Collector):
    service = "cloudformation"

    def stacks(self) -> list[dict[str, Any]]:
        """Stacks that exist (DescribeStacks omits deleted stacks)."""
        return self.memo("stacks", lambda: self.paginate("describe_stacks", "Stacks"))
