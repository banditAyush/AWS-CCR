"""CloudFormation API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import NotFound
from awsccr.core.collector import Collector


class CloudFormationCollector(Collector):
    service = "cloudformation"

    def stacks(self) -> list[dict[str, Any]]:
        """Stacks that exist (DescribeStacks omits deleted stacks)."""
        return self.memo("stacks", lambda: self.paginate("describe_stacks", "Stacks"))

    def template(self, stack: str) -> Any:
        """A stack's original template body (dict for JSON, str for YAML), or None.

        Used only by the manual secrets sweep (D-105); checks never copy template text
        into results.
        """

        def fetch() -> Any:
            try:
                return self.call("get_template", StackName=stack).get("TemplateBody")
            except NotFound:
                return None

        return self.memo(("template", stack), fetch)
